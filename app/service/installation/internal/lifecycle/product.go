package lifecycle

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"

	managed "github.com/xiak/matrix/api/adapter/managedservice/v1"
	"github.com/xiak/matrix/app/service/installation/release"
)

// ProductInventory belongs to the installation, not a tenant. Its generation
// fences concurrent admissions, including removals of dependencies. No tenant
// quota, credential or provider state crosses this boundary.
type ProductInventory struct {
	// Removal never transfers the retained tenant history to another publisher.
	Retained   map[string]ProductPackage `json:"retained,omitempty"`
	Generation uint64                    `json:"generation"`
	Bindings   []ProductBinding          `json:"bindings"`
	Pending    *ProductChange            `json:"pending,omitempty"`
	Last       *ProductReceipt           `json:"last,omitempty"`
}

type ProductPackage struct {
	Release release.ReleaseIdentity `json:"release"`
	Digest  string                  `json:"digest"`
	Signer  string                  `json:"signer"`
	// The installation-signed execution adapter has its own immutable digest.
	// An engine publisher cannot replace code that holds service credentials.
	RuntimeDigest string `json:"runtimeDigest,omitempty"`
}

type ProductBinding struct {
	ID          string          `json:"id"`
	Current     ProductPackage  `json:"current"`
	Previous    *ProductPackage `json:"previous,omitempty"`
	SalesClosed bool            `json:"salesClosed,omitempty"`
}

type ProductAction string

const (
	InstallProduct   ProductAction = "INSTALL"
	UpgradeProduct   ProductAction = "UPGRADE"
	RollbackProduct  ProductAction = "ROLLBACK"
	CloseSales       ProductAction = "CLOSE_SALES"
	OpenSales        ProductAction = "OPEN_SALES"
	UninstallProduct ProductAction = "UNINSTALL"
)

// ExpectedGeneration and the complete verified intent form the replay key.
// Only install and upgrade carry candidate bytes. Rollback uses the sealed
// predecessor, never an operator-selected target.
type ProductChange struct {
	ProductID          string          `json:"productId"`
	Action             ProductAction   `json:"action"`
	ExpectedGeneration uint64          `json:"expectedGeneration"`
	Candidate          *ProductPackage `json:"candidate,omitempty"`
}

type ProductReceipt struct {
	Change  ProductChange `json:"change"`
	Outcome Outcome       `json:"outcome"`
}

// OwnsRuntime distinguishes executable application packages from tenant
// engines that must run behind the installation's shared execution adapter.
func OwnsRuntime(id string) bool {
	return id == string(release.ProductApplicationPaaS) || id == string(release.ProductDevOps)
}

func (p ProductPackage) validFor(id string) bool {
	if OwnsRuntime(id) {
		if p.RuntimeDigest != "" {
			return false
		}
	} else if _, ok := managed.Provider(id); !ok || !digestPattern.MatchString(p.RuntimeDigest) {
		return false
	}
	return release.ValidateReleaseIdentity(p.Release) == nil &&
		digestPattern.MatchString(p.Digest) && trustFingerprintPattern.MatchString(p.Signer)
}

func (p ProductPackage) succeeds(current ProductPackage) bool {
	return p.Signer == current.Signer && p.RuntimeDigest == current.RuntimeDigest && p.Digest != current.Digest &&
		p.Release.PreviousID == current.Release.ID && p.Release.PreviousVersion == current.Release.Version
}

func (change ProductChange) validate() error {
	if _, ok := managed.Provider(change.ProductID); (!ok && !OwnsRuntime(change.ProductID)) || change.ExpectedGeneration >= 9007199254740991 {
		return ErrPrecondition
	}
	switch change.Action {
	case InstallProduct, UpgradeProduct:
		if change.Candidate == nil || !change.Candidate.validFor(change.ProductID) || (change.Action == UpgradeProduct && change.Candidate.Release.PreviousID == "") {
			return ErrPrecondition
		}
	case CloseSales, OpenSales, UninstallProduct, RollbackProduct:
		if change.Candidate != nil {
			return ErrPrecondition
		}
	default:
		return ErrPrecondition
	}
	return nil
}

func checkBindings(bindings []ProductBinding) error {
	selection := make([]managed.Binding, 0, len(bindings))
	var last, adapter string
	for _, b := range bindings {
		if b.ID <= last || !b.Current.validFor(b.ID) || (b.Previous != nil && (!b.Previous.validFor(b.ID) || !b.Current.succeeds(*b.Previous))) {
			return ErrPrecondition
		}
		last = b.ID
		if OwnsRuntime(b.ID) {
			continue
		}
		if adapter != "" && adapter != b.Current.RuntimeDigest {
			return ErrPrecondition
		}
		adapter = b.Current.RuntimeDigest
		selection = append(selection, managed.Binding{ID: b.ID, SalesClosed: b.SalesClosed})
	}
	return managed.ValidateBindings(selection)
}

// PublishedBindings partitions only committed bindings. Paused bindings
// remain discoverable but cannot authorize execution. Engines move together
// because they share one execution adapter.
func (inventory ProductInventory) PublishedBindings() (active, paused []ProductBinding) {
	active = make([]ProductBinding, 0, len(inventory.Bindings))
	if inventory.Pending != nil {
		paused = []ProductBinding{}
	}
	for _, b := range inventory.Bindings {
		if c := inventory.Pending; c != nil && (b.ID == c.ProductID || (!OwnsRuntime(c.ProductID) && !OwnsRuntime(b.ID))) {
			paused = append(paused, b)
			continue
		}
		active = append(active, b)
	}
	return active, paused
}

func (inventory ProductInventory) Binding(id string) (ProductBinding, bool) {
	for _, b := range inventory.Bindings {
		if b.ID == id {
			return b, true
		}
	}
	return ProductBinding{}, false
}

func (journal Journal) Inventory() ProductInventory {
	if journal.Products == nil {
		return ProductInventory{Bindings: []ProductBinding{}}
	}
	return *journal.Products
}

// ProposedBindings returns an isolated candidate. Only FinishProductChange
// can replace the committed bindings used by discovery.
func (inventory ProductInventory) ProposedBindings() ([]ProductBinding, error) {
	if inventory.Pending == nil || inventory.Pending.validate() != nil || inventory.Pending.ExpectedGeneration != inventory.Generation {
		return nil, ErrPrecondition
	}
	change := *inventory.Pending
	next := slices.Clone(inventory.Bindings)
	index, found := slices.BinarySearchFunc(next, change.ProductID, func(b ProductBinding, id string) int { return strings.Compare(b.ID, id) })
	if (found && change.Action == InstallProduct) || (!found && change.Action != InstallProduct) {
		return nil, ErrPrecondition
	}
	switch change.Action {
	case InstallProduct:
		prior, retained := inventory.Retained[change.ProductID]
		if retained && prior != *change.Candidate || !retained && change.Candidate.Release.PreviousID != "" {
			return nil, ErrPrecondition
		}
		for _, owner := range inventory.Retained {
			if owner.RuntimeDigest != "" && change.Candidate.RuntimeDigest != "" && owner.RuntimeDigest != change.Candidate.RuntimeDigest {
				return nil, ErrPrecondition
			}
		}
		next = slices.Insert(next, index, ProductBinding{ID: change.ProductID, Current: *change.Candidate, SalesClosed: retained})
	case UpgradeProduct:
		before := next[index].Current
		if !change.Candidate.succeeds(before) {
			return nil, ErrPrecondition
		}
		next[index].Previous = &before
		next[index].Current = *change.Candidate
	case RollbackProduct:
		if next[index].Previous == nil {
			return nil, ErrPrecondition
		}
		next[index].Current = *next[index].Previous
		next[index].Previous = nil
	case CloseSales, OpenSales:
		closed := change.Action == CloseSales
		if next[index].SalesClosed == closed {
			return nil, ErrPrecondition
		}
		next[index].SalesClosed = closed
	case UninstallProduct:
		if !next[index].SalesClosed {
			return nil, ErrPrecondition
		}
		next = slices.Delete(next, index, index+1)
	}
	if checkBindings(next) != nil {
		return nil, ErrPrecondition
	}
	return next, nil
}

func BeginProductChange(j Journal, change ProductChange) (Journal, Replay, error) {
	if ValidateJournal(j) != nil || j.Node != nil || j.CurrentReleaseID == "" || change.validate() != nil {
		return Journal{}, ReplayNone, ErrPrecondition
	}
	if j.Active != nil {
		return Journal{}, ReplayNone, ErrCommandInProgress
	}
	if j.Last != nil && j.Last.Outcome == OutcomeManualIntervention {
		return Journal{}, ReplayNone, ErrManualIntervention
	}
	inventory := j.Inventory()
	if inventory.Pending != nil {
		if reflect.DeepEqual(*inventory.Pending, change) {
			return j, ReplayActive, nil
		}
		return Journal{}, ReplayNone, ErrCommandInProgress
	}
	if inventory.Last != nil && reflect.DeepEqual(inventory.Last.Change, change) {
		return j, ReplayCompleted, nil
	}
	if change.ExpectedGeneration != inventory.Generation {
		return Journal{}, ReplayNone, ErrCommandConflict
	}
	if change.Candidate != nil {
		pkg := *change.Candidate
		change.Candidate = &pkg
	}
	inventory.Pending = &change
	if _, err := inventory.ProposedBindings(); err != nil {
		return Journal{}, ReplayNone, err
	}
	j.Products = &inventory
	j.Version++
	return j, ReplayNone, ValidateJournal(j)
}

// A caller may seal success only after proof of readiness (or safe removal).
// A failed effect with unknown rollback stays pending for exact reconciliation.
func FinishProductChange(j Journal, change ProductChange, outcome Outcome) (Journal, error) {
	if ValidateJournal(j) != nil || j.Products == nil || j.Products.Pending == nil || !reflect.DeepEqual(*j.Products.Pending, change) {
		return Journal{}, ErrCommandConflict
	}
	inventory := *j.Products
	switch outcome {
	case OutcomeSucceeded:
		bindings, err := inventory.ProposedBindings()
		if err != nil {
			return Journal{}, err
		}
		if change.Action == UninstallProduct {
			previous, _ := inventory.Binding(change.ProductID)
			inventory.Retained = maps.Clone(inventory.Retained)
			if inventory.Retained == nil {
				inventory.Retained = make(map[string]ProductPackage)
			}
			inventory.Retained[change.ProductID] = previous.Current
		} else if change.Action == InstallProduct && inventory.Retained != nil {
			inventory.Retained = maps.Clone(inventory.Retained)
			delete(inventory.Retained, change.ProductID)
			if len(inventory.Retained) == 0 {
				inventory.Retained = nil
			}
		}
		inventory.Bindings = bindings
	case OutcomeRolledBack:
	default:
		return Journal{}, ErrInvalidTransition
	}
	inventory.Last = &ProductReceipt{Change: *inventory.Pending, Outcome: outcome}
	inventory.Generation++
	inventory.Pending = nil
	j.Products = &inventory
	j.Version++
	return j, ValidateJournal(j)
}

func validateInventory(j Journal) error {
	i := j.Products
	if i == nil {
		return nil
	}
	if j.CurrentReleaseID == "" || j.Node != nil || i.Bindings == nil || i.Generation >= 9007199254740992 ||
		(i.Generation == 0) != (i.Last == nil) || (i.Generation == 0 && (len(i.Bindings) > 0 || i.Pending == nil)) || checkBindings(i.Bindings) != nil {
		return ErrPrecondition
	}
	runtime := ""
	for _, b := range i.Bindings {
		if !OwnsRuntime(b.ID) {
			runtime = b.Current.RuntimeDigest
			break
		}
	}
	for id, retained := range i.Retained {
		_, active := i.Binding(id)
		if active || !retained.validFor(id) || i.Generation == 0 {
			return ErrPrecondition
		}
		if OwnsRuntime(id) {
			continue
		}
		if runtime != "" && runtime != retained.RuntimeDigest {
			return ErrPrecondition
		}
		runtime = retained.RuntimeDigest
	}
	if i.Last != nil && (i.Last.Change.validate() != nil || i.Last.Change.ExpectedGeneration+1 != i.Generation ||
		(i.Last.Outcome != OutcomeSucceeded && i.Last.Outcome != OutcomeRolledBack)) {
		return ErrPrecondition
	}
	if i.Pending != nil {
		if j.Active != nil {
			return ErrCommandInProgress
		}
		_, err := i.ProposedBindings()
		return err
	}
	return nil
}

func validateProductTransition(before, after Journal) error {
	if reflect.DeepEqual(before.Products, after.Products) {
		if before.Products != nil && before.Products.Pending != nil {
			return ErrCommandInProgress
		}
		return nil
	}
	invalid := errors.New("product inventory change lacks an exact sealed transition")
	if after.Products == nil {
		return invalid
	}
	var expected Journal
	var err error
	if after.Products.Pending != nil {
		var replay Replay
		expected, replay, err = BeginProductChange(before, *after.Products.Pending)
		if replay != ReplayNone {
			return invalid
		}
	} else if after.Products.Last != nil {
		receipt := after.Products.Last
		expected, err = FinishProductChange(before, receipt.Change, receipt.Outcome)
	} else {
		return invalid
	}
	if err != nil || !reflect.DeepEqual(expected, after) {
		return invalid
	}
	return nil
}
