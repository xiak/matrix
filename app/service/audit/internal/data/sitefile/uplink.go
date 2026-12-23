package sitefile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/xiak/matrix/app/service/audit/internal/domain/site"
)

type Uplink struct{ Client *http.Client }

func (h Uplink) Send(ctx context.Context, b site.Transfer) (site.Receipt, error) {
	var out site.Receipt
	body, err := json.Marshal(b)
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://site-intake:8443/v1/file:sync", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.Client.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 403 {
		return out, site.ErrForbidden
	}
	if resp.StatusCode != 200 {
		return out, errors.New("site intake unavailable")
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 2048)).Decode(&out)
	return out, err
}
