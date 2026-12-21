package runnersandboxdocker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

func compileCommand(pkg string) []string {
	if pkg == "" {
		pkg = "."
	}
	// Only fixed toolchain commands, with no evaluation of repository text.
	// The binary is the only stdout frame stream. It is never a verification log.
	return []string{"/bin/sh", "-ec", "go build -mod=vendor -trimpath -buildvcs=false -o /tmp/app \"$1\" >&2; test -x /tmp/app; test $(wc -c < /tmp/app) -le 33554432; base64 /tmp/app", "matrix-go-build", pkg}
}

// BuildMainline never accepts toolchain, environment, network or host write
// overrides. Each step receives only the same read-only source snapshot.
func (c *Client) BuildMainline(ctx context.Context, effect, root, pkg string) ([]byte, error) {
	if c == nil || !devops.ValidMainPackage(pkg) || !validEffectID(effect) || !validSourceRoot(root) {
		return nil, ErrInvalid
	}
	ready, err := c.Preflight(ctx)
	if err != nil || !ready.Eligible {
		return nil, ErrIneligible
	}
	for _, step := range []devops.VerificationStep{{Ordinal: 1, Kind: devops.VerificationStepGoTest}, {Ordinal: 2, Kind: devops.VerificationStepGoVet}} {
		plan, err := NewStepPlan(effect, step, root)
		if err != nil {
			return nil, err
		}
		if _, err = c.mainlineStep(ctx, plan, false); err != nil {
			return nil, err
		}
	}
	plan, err := stepPlan(effect, "3", root, compileCommand(pkg))
	if err != nil {
		return nil, err
	}
	return c.mainlineStep(ctx, plan, true)
}

func (c *Client) mainlineStep(ctx context.Context, plan ContainerPlan, output bool) (binary []byte, result error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(devops.FixedStepTimeoutSeconds)*time.Second)
	defer cancel()
	if err := c.CreateStep(ctx, plan); err != nil {
		return nil, err
	}
	defer func() {
		cleanup, stop := boundedCleanupContext(ctx)
		defer stop()
		if result != nil {
			_, _ = c.CancelStep(cleanup, plan)
		}
		if err := c.DeleteStep(cleanup, plan); err != nil {
			result = errors.Join(result, err)
			binary = nil
		}
	}()
	if err := c.StartStep(ctx, plan); err != nil {
		return nil, err
	}
	container, state, err := c.inspectStepReference(ctx, plan, plan.Name())
	if err != nil {
		return nil, err
	}
	if state == StepRunning {
		if exit, err := c.waitStep(ctx, container.ID); err != nil || exit != 0 {
			return nil, ErrUnavailable
		}
		_, state, err = c.inspectStepReference(ctx, plan, container.ID)
	}
	if err != nil || state != StepPassed {
		return nil, ErrUnavailable
	}
	if !output {
		return nil, nil
	}
	response, err := c.engineRequest(ctx, http.MethodGet, logsPath(container.ID, false), nil, false)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength > maximumLogTransportBytes {
		return nil, ErrUnavailable
	}
	return readExecutable(response.Body)
}

func readExecutable(src io.Reader) ([]byte, error) {
	var stream bytes.Buffer
	reader := io.LimitReader(src, maximumLogTransportBytes+1)
	var header [8]byte
	for {
		if _, err := io.ReadFull(reader, header[:]); err == io.EOF {
			break
		} else if err != nil || binary.BigEndian.Uint32(header[:4]) != 1<<24 {
			return nil, ErrInvalid
		}
		n := int64(binary.BigEndian.Uint32(header[4:]))
		if n <= 0 || n+int64(stream.Len()) > 48<<20 {
			return nil, ErrInvalid
		}
		if _, err := io.CopyN(&stream, reader, n); err != nil {
			return nil, ErrInvalid
		}
	}
	data, err := io.ReadAll(io.LimitReader(base64.NewDecoder(base64.StdEncoding.Strict(), &stream), (32<<20)+1))
	if err != nil || len(data) == 0 || len(data) > 32<<20 {
		return nil, ErrInvalid
	}
	return data, nil
}

func validCompileCommand(cmd []string) bool {
	return len(cmd) == 5 && (cmd[4] == "." || devops.ValidMainPackage(cmd[4])) && equalStrings(cmd, compileCommand(cmd[4]))
}
