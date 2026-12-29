package buildexecution

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
)

// The worker never executes or checks out user code. It emits one canonical
// source archive for the existing read-only, networkless Go verification job.
const jointExpandedLimit = 32 << 20
const jointModules = "_matrix_modules"

type moduleFile struct {
	sourcearchive.Member
	data []byte
}

type goModule struct {
	name    string
	files   []moduleFile
	imports map[string]bool
	tests   bool
	vendor  []byte
}

var moduleName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)

// Accept the simple, unquoted module form. In particular a replace must
// never redirect the test to an unselected checkout or to an old copy.
func (m *goModule) readMod(data []byte) error {
	if len(data) > 128<<10 {
		return sourcearchive.ErrInvalid
	}
	for _, line := range strings.Split(string(data), "\n") {
		part, _, _ := strings.Cut(line, "//")
		words := strings.Fields(part)
		if len(words) == 0 {
			continue
		}
		switch words[0] {
		case "module":
			if len(words) != 2 || m.name != "" || !moduleName.MatchString(words[1]) || path.Clean(words[1]) != words[1] {
				return sourcearchive.ErrInvalid
			}
			m.name = words[1]
		case "replace", "toolchain", "exclude":
			return sourcearchive.ErrInvalid
		}
	}
	return nil
}

// Check selection against the fixed Linux sandbox, never the worker OS.
// MatchFile receives only this archive member, including for build tags.
func (m *goModule) inspectHost(name string, data []byte) error {
	if len(data) > 2<<20 {
		return sourcearchive.ErrInvalid
	}
	for _, part := range strings.Split(name, "/") {
		if strings.HasPrefix(part, ".") || strings.HasPrefix(part, "_") || part == "testdata" || part == "vendor" {
			return nil
		}
	}
	target := build.Context{GOOS: "linux", GOARCH: "amd64", Compiler: "gc", ReleaseTags: build.Default.ReleaseTags, ToolTags: []string{"amd64.v1"},
		OpenFile: func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }}
	match, err := target.MatchFile(".", path.Base(name))
	if err != nil {
		return sourcearchive.ErrInvalid
	}
	if !match {
		return nil
	}
	mode := parser.ImportsOnly | parser.SkipObjectResolution
	test := strings.HasSuffix(name, "_test.go")
	if test {
		mode = parser.SkipObjectResolution
	}
	file, err := parser.ParseFile(token.NewFileSet(), name, data, mode)
	if err != nil {
		return sourcearchive.ErrInvalid
	}
	for _, imp := range file.Imports {
		if imp.Path.Value == "\"C\"" || imp.Path.Value == "`C`" {
			return nil
		}
	}
	for _, imp := range file.Imports {
		if p, e := strconv.Unquote(imp.Path.Value); e == nil {
			m.imports[p] = true
		}
	}
	if test {
		for _, decl := range file.Decls {
			f, ok := decl.(*ast.FuncDecl)
			if !ok || f.Recv != nil || f.Name.Name == "TestMain" || !strings.HasPrefix(f.Name.Name, "Test") || f.Type.Params.NumFields() != 1 {
				continue
			}
			suffix := strings.TrimPrefix(f.Name.Name, "Test")
			if suffix == "" || suffix[0] < 'a' || suffix[0] > 'z' {
				m.tests = true
				break
			}
		}
	}
	return nil
}

func (m *goModule) add(member sourcearchive.Member, reader io.Reader, host bool) error {
	name := member.Path
	if name == jointModules || strings.HasPrefix(name, jointModules+"/") || path.Base(name) == "go.work" || path.Base(name) == "go.work.sum" || strings.HasSuffix(name, "/go.mod") {
		return sourcearchive.ErrInvalid
	}
	data, err := io.ReadAll(reader)
	if err != nil || int64(len(data)) != member.Size {
		return sourcearchive.ErrInvalid
	}
	switch {
	case name == "go.mod":
		if err := m.readMod(data); err != nil {
			return err
		}
	case host && name == "vendor/modules.txt":
		if len(data) > 1<<20 || bytes.Contains(data, []byte("=>")) || bytes.Contains(data, []byte("## workspace")) {
			return sourcearchive.ErrInvalid
		}
		m.vendor = data
		return nil
	case host && strings.HasSuffix(name, ".go") && !strings.HasPrefix(name, "vendor/"):
		if err := m.inspectHost(name, data); err != nil {
			return err
		}
	}
	m.files = append(m.files, moduleFile{member, data})
	return nil
}

func loadModule(ctx context.Context, store ArchiveReader, receipt sourcearchive.Receipt, host bool) (goModule, error) {
	var m goModule
	src, err := store.Open(ctx, receipt)
	if err != nil || src == nil {
		return m, ErrArchiveUnavailable
	}
	m.imports = make(map[string]bool)
	h := sha256.New()
	raw := &io.LimitedReader{R: io.TeeReader(src, h), N: receipt.ArchiveBytes + 1}
	var size int64
	content, err := sourcearchive.Visit(ctx, raw, func(member sourcearchive.Member, r io.Reader) error {
		if member.Size > receipt.ExpandedBytes-size {
			return sourcearchive.ErrInvalid
		}
		size += member.Size
		return m.add(member, r, host)
	})
	closeErr := src.Close()
	if err != nil || closeErr != nil || raw.N != 1 || "sha256:"+hex.EncodeToString(h.Sum(nil)) != receipt.ArchiveDigest ||
		content.ExpandedBytes != receipt.ExpandedBytes || content.PathCount != receipt.PathCount || m.name == "" {
		return m, sourcearchive.ErrInvalid
	}
	return m, nil
}

func inside(name, root string) bool { return name == root || strings.HasPrefix(name, root+"/") }

func jointWorkspace(ctx context.Context, store ArchiveReader, plan domain.JointPlan, sources []sourcearchive.Receipt) ([]byte, sourcearchive.Content, error) {
	var empty sourcearchive.Content
	if !plan.Valid() || len(sources) != len(plan.Sources) {
		return nil, empty, ErrInvalidCommand
	}
	var total int64
	var paths uint64
	modules := make([]goModule, len(sources))
	for i, s := range sources {
		q := plan.Sources[i]
		if sourcearchive.ValidateReceipt(s) != nil || s.TenantID != plan.Scope.TenantID || s.RunID != q.Run || s.InputDigest != q.InputDigest || s.ArchiveDigest != q.Digest || s.MergeBase == "" {
			return nil, empty, ErrInvalidCommand
		}
		total += s.ExpandedBytes
		paths += s.PathCount
		if total > jointExpandedLimit || paths >= sourcearchive.MaximumPathCount {
			return nil, empty, sourcearchive.ErrInvalid
		}
	}
	for i, s := range sources {
		m, err := loadModule(ctx, store, s, i == 0)
		if err != nil {
			return nil, empty, err
		}
		for _, other := range modules[:i] {
			if inside(m.name, other.name) || inside(other.name, m.name) {
				return nil, empty, sourcearchive.ErrInvalid
			}
		}
		modules[i] = m
	}
	host := modules[0]
	if !host.tests || len(host.vendor) == 0 {
		return nil, empty, sourcearchive.ErrInvalid
	}
	var files []sourcearchive.File
	add := func(name string, data []byte, exec bool) {
		files = append(files, sourcearchive.File{Path: name, Size: int64(len(data)), Executable: exec, Open: func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(data)), nil
		}})
	}
	work := "go 1.26.0\n\nuse (\n\t.\n"
	for i, m := range modules[1:] {
		used := false
		for p := range host.imports {
			if inside(p, m.name) {
				used = true
				break
			}
		}
		if !used || !bytes.Contains(append([]byte("\n"), host.vendor...), []byte("\n# "+m.name+" v")) {
			return nil, empty, sourcearchive.ErrInvalid
		}
		dir := jointModules + "/" + strconv.Itoa(i+1)
		work += "\t./" + dir + "\n"
		for _, f := range m.files {
			add(dir+"/"+f.Path, f.data, f.Executable)
		}
	}
	add("go.work", []byte(work+")\n"), false)
	add("vendor/modules.txt", append([]byte("## workspace\n"), host.vendor...), false)
	// A workspace dependency must be resolved to this revision. Remove the
	// entire old subtree, including packages deleted by the new revision.
outer:
	for _, f := range host.files {
		for _, m := range modules[1:] {
			if inside(f.Path, "vendor/"+m.name) {
				continue outer
			}
		}
		add(f.Path, f.data, f.Executable)
	}
	var dst bytes.Buffer
	content, err := sourcearchive.Write(ctx, &dst, files)
	if err != nil || content.ExpandedBytes > jointExpandedLimit || int64(dst.Len()) > sourcearchive.MaximumArchiveBytes {
		return nil, empty, sourcearchive.ErrInvalid
	}
	return dst.Bytes(), content, nil
}
