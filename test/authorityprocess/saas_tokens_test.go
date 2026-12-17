package authorityprocess

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// This opt-in experiment sends only the fixed synthetic prompts below.
// IAM identities, trial prices and financial reports stay in the local lab.
func exerciseModelCosts(t *testing.T, ctx context.Context, root, dir, iam, operator string, live bool) []string {
	t.Helper()
	var secrets []string
	newParty := func(label string) trialParty {
		p, keys := trialIdentity(t, iam, operator, label)
		secrets = append(secrets, keys...)
		return p
	}
	buyer, other, collector, finance, team := newParty("buyer"), newParty("other"), newParty("meter"), newParty("finance"), newParty("provider")
	grants := []map[string]any{buyer.grant(), other.grant(), collector.grant(), finance.grant(), team.grant()}
	const product = "text-inference"
	const quoteID = "text-monthly"
	const path = "token-studies/" + product
	grants[0]["products"], grants[1]["products"] = []string{product}, []string{product}
	grants[2]["collect"] = []string{"ovh-input", "ovh-output"}
	grants[3]["finance"], grants[4]["center"] = true, "ai-team"
	now := time.Now().UTC()
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	raw, err := os.ReadFile(filepath.Join(root, "app", "service", "commerce", "testdata", "ovhcloud-trial.json"))
	var config struct {
		Offer               map[string]any
		Pricing, MeterRates map[string]json.RawMessage
		Rates               map[string]string
	}
	if err != nil || json.Unmarshal(raw, &config) != nil {
		t.Fatal("token price card")
	}
	config.Offer["from"], config.Offer["until"] = now.Add(-time.Minute), now.Add(time.Hour)
	meters := map[string]any{}
	var assignments []any
	for _, unit := range []string{"input", "output"} {
		k := config.Rates[unit]
		meters[k] = map[string]any{"source": "model-usage", "account": team.account, "resource": "ovh-mistral-small", "product": product, "environment": "lab", "unit": unit + "-token", "rate": config.MeterRates[k]}
		assignments = append(assignments, map[string]any{"meter": k, "from": start, "until": start.AddDate(0, 1, 0), "weights": map[string]int{"ai-team": 1}})
	}
	book := map[string]any{"period": now.Format("2006-01"), "currency": "EUR", "version": "model-trial-1", "centers": map[string]any{"ai-team": map[string]any{"account": team.account, "payer": "company", "budgetMinor": 110}}, "meters": meters, "assignments": assignments}
	policy := encodeTrial(t, map[string]any{"offers": []any{config.Offer}, "grants": grants, "book": book, "pricing": map[string]any{product: config.Pricing}, "tokens": map[string]any{product: map[string]any{"product": product, "buyer": buyer.account, "quote": quoteID, "rates": config.Rates}}})
	api, binary, pw := provisionTrialCommerce(t, ctx, root, dir, iam, policy)
	defer api.child.stop()
	req := map[string]any{"product": product, "revision": "text-trial-1", "region": "eu", "currency": "EUR", "isolation": "account", "mode": "preset", "profile": config.Rates["model"], "needs": map[string]int{"calls": 100000, "inputTokens": 32, "outputTokens": 24, "maxOutputTokens": 96}}
	var choices []struct {
		Fingerprint                 string
		TotalMinor, AdjustmentMinor int
	}
	if json.Unmarshal(api.call(t, buyer.key, "evaluations", req, 200), &choices) != nil || len(choices) != 1 || choices[0].TotalMinor != 138 || choices[0].AdjustmentMinor != 34 {
		t.Fatal("unprotected quotation")
	}
	revision := choices[0].Fingerprint
	price := api.call(t, buyer.key, "quotes", map[string]any{"id": quoteID, "request": req, "fingerprint": revision}, 200)
	for _, term := range []string{"targetBps", "forecastMinor", "budgetMinor", "meterRates", "ovh-input", "tokenNano"} {
		if bytes.Contains(price, []byte(term)) {
			t.Fatal("private financial information in price")
		}
	}
	api.call(t, other.key, "quotes/"+quoteID, nil, 404)
	admission := map[string]any{"revision": revision, "provider": config.Rates["provider"], "model": config.Rates["model"], "input": 42, "call": "control"}
	api.call(t, collector.key, path+"/estimates", admission, 409)
	api.call(t, buyer.key, "quotes/"+quoteID+"/confirm", map[string]string{"fingerprint": revision}, 200)
	t.Log("EUR 100k calls monthly forecast 96 cents list 104 protected 138")
	for _, key := range []string{buyer.key, other.key, team.key, collector.key} {
		api.call(t, key, path+"/margin", nil, 403)
	}
	api.call(t, finance.key, path+"/margin", nil, 422)
	api.call(t, buyer.key, path+"/estimates", admission, 403)
	api.call(t, collector.key, "measurements", map[string]any{"meter": "ovh-input", "source": "model-usage", "quantity": 1}, 403)
	admission["model"] = "wrong"
	api.call(t, collector.key, path+"/estimates", admission, 409)
	admission["model"] = config.Rates["model"]
	var report struct {
		Calls []struct {
			Estimate struct {
				Call          string
				Expected      struct{ Input, Output int64 }
				EstimatedNano int64
				At            time.Time
			}
			Receipt struct {
				Call, Receipt string
				Usage         struct{ Input, Cached, Output int64 }
				Total         int64
			}
			CostNano, DeltaNano, DeltaBPS int64
		}
		Pending                                                                            []any
		Incomplete                                                                         bool
		DeltaNano, DeltaBPS                                                                int64
		EstimatedNano, CostNano, RevenueNano, GrossNano, GrossBPS, MonthlyMinor, Allowance int64
		Pricing                                                                            *struct {
			TargetBPS, EstimatedMonthlyCostMinor, ApprovedMinimumMinor, RecommendedMinimumMinor, BudgetMinor int64
			OverBudget, BelowTarget                                                                          bool
		}
	}
	texts := []struct{ id, text string }{
		{"a-label", "Answer with the single word READY. Do not add punctuation."},
		{"b-summary", "用一句中文概括这次演练，不超过三十个字。订单服务在上午十点收到五十笔测试订单，四十九笔立即成功，一笔重试后成功，库存余额与订单记录一致。"},
		{"c-guide", "Write a numbered list of twelve clear steps to prepare a small vegetable garden in spring. Include a short explanation for each step, around twelve words per item."},
	}
	// The offline gate uses fixed counters, never substitutes for a live
	// provider run, and intentionally exercises both alert thresholds.
	if !live {
		t.Log("OFFLINE fixed counts for accounting checks only")
	}
	for i, probe := range texts {
		if live && i > 0 {
			time.Sleep(65 * time.Second)
		}
		work := t.TempDir()
		receipt := filepath.Join(work, "receipt")
		text := probe.text
		if !live {
			text = ""
		}
		input := writeProtectedFile(t, work, "request", encodeTrial(t, map[string]any{"endpoint": api.endpoint, "certificate": api.certificate, "study": product, "credential": collector.key, "call": probe.id, "revision": revision, "syntheticText": text}))
		run := func() []byte {
			cmd := exec.CommandContext(ctx, binary, "meter-tokens")
			cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "MATRIX_COMMERCE_SAMPLE_FILE=" + input, "MATRIX_COMMERCE_RECEIPT_FILE=" + receipt}
			out, err := cmd.Output()
			if err != nil {
				info, stat := os.Stat(receipt)
				t.Fatalf("provider trial %s failed after admission=%t saved=%t", probe.id, len(out) > 0, stat == nil && info.Size() > 0)
			}
			if bytes.Contains(out, []byte(probe.text)) || bytes.Contains(out, []byte(collector.key)) {
				t.Fatal("collector output disclosure")
			}
			return out
		}
		var ack struct {
			Call     string
			Expected struct{ Input, Output int64 }
			Limit    int64
		}
		var admitted []byte
		if live {
			admitted = run()
		} else {
			admission["call"] = probe.id
			admission["input"] = []int{19, 72, 44}[i]
			admitted = api.call(t, collector.key, path+"/estimates", admission, 200)
			var pending struct {
				Incomplete        bool
				Pending           []any
				Pricing, GrossBPS *json.RawMessage
			}
			if json.Unmarshal(api.call(t, finance.key, path+"/margin", nil, 200), &pending) != nil || !pending.Incomplete || len(pending.Pending) != 1 || pending.Pricing != nil || pending.GrossBPS != nil {
				t.Fatal("pending call treated as paid")
			}
			var teamState struct {
				Incomplete bool
				Summary    struct{ PendingCalls int }
			}
			if json.Unmarshal(api.call(t, team.key, "costs", nil, 200), &teamState) != nil || !teamState.Incomplete || teamState.Summary.PendingCalls != 1 {
				t.Fatal("pending call absent from team accounting")
			}
			in, out := []int{17, 80, 40}[i], []int{3, 40, 96}[i]
			use := map[string]any{"call": probe.id, "provider": config.Rates["provider"], "model": config.Rates["model"], "receipt": "fixture-" + probe.id, "usage": map[string]int{"input": in, "output": out, "cached": 0}, "total": in + out}
			receipt = writeProtectedFile(t, work, "offline-receipt", encodeTrial(t, map[string]any{"study": product, "revision": revision, "usage": use}))
			if len(run()) != 0 {
				t.Fatal("offline receipt sent to model")
			}
		}
		if json.Unmarshal(admitted, &ack) != nil || ack.Call != probe.id || ack.Limit != 96 || ack.Expected.Output != 24 {
			t.Fatal("missing pre-call plan")
		}
		if len(run()) != 0 {
			t.Fatal("replay dispatched again")
		}
		admission["call"] = probe.id
		api.call(t, collector.key, path+"/estimates", admission, 409)
		raw, err := os.ReadFile(receipt)
		if err != nil || bytes.Contains(raw, []byte(probe.text)) || bytes.Contains(raw, []byte(collector.key)) {
			t.Fatal("invalid receipt")
		}
		var saved struct{ Usage map[string]any }
		if json.Unmarshal(raw, &saved) != nil {
			t.Fatal("saved usage")
		}
		api.call(t, buyer.key, path+"/usage", saved.Usage, 403)
		saved.Usage["total"] = 0
		api.call(t, collector.key, path+"/usage", saved.Usage, 409)
		data := api.call(t, finance.key, path+"/margin", nil, 200)
		if bytes.Contains(data, []byte(probe.text)) || json.Unmarshal(data, &report) != nil || report.Incomplete || report.Pricing == nil || report.DeltaNano != report.CostNano-report.EstimatedNano || len(report.Calls) != i+1 || len(report.Pending) != 0 {
			t.Fatal("finance report")
		}
		r := report.Calls[i]
		e, u := r.Estimate, r.Receipt
		if e.Call != probe.id || u.Call != e.Call || u.Receipt == "" || e.At.IsZero() || e.Expected != ack.Expected || u.Usage.Input+u.Usage.Output != u.Total || u.Usage.Cached > u.Usage.Input ||
			e.EstimatedNano != 90*e.Expected.Input+280*e.Expected.Output || r.CostNano != 90*u.Usage.Input+280*u.Usage.Output || r.DeltaNano != r.CostNano-e.EstimatedNano {
			t.Fatal("token cost mismatch")
		}
		p := report.Pricing
		t.Logf("call=%s input=%d output=%d expectedInput=%d expectedOutput=%d estimateNano=%d costNano=%d deltaNano=%d bps=%d runningGrossBPS=%d over=%t low=%t", e.Call, u.Usage.Input, u.Usage.Output, e.Expected.Input, e.Expected.Output, e.EstimatedNano, r.CostNano, r.DeltaNano, r.DeltaBPS, report.GrossBPS, p.OverBudget, p.BelowTarget)
		n := int64(i + 1)
		if report.Allowance != 100000 || report.MonthlyMinor != 138 || report.RevenueNano != 13800*n || report.GrossNano != report.RevenueNano-report.CostNano || p.TargetBPS != 3000 || p.ApprovedMinimumMinor != 138 || p.BudgetMinor != 110 ||
			p.OverBudget != (report.CostNano > 11000*n) || p.BelowTarget != (report.CostNano > 9660*n) || p.EstimatedMonthlyCostMinor != (report.CostNano+100*n-1)/(100*n) || p.RecommendedMinimumMinor != max(int64(100), (report.CostNano+70*n-1)/(70*n)) {
			t.Fatal("price protection or warning")
		}
	}
	var teamBill struct {
		Summary    struct{ TokenNano, RuntimeNano int64 }
		Items      []any
		Incomplete bool
	}
	if json.Unmarshal(api.call(t, team.key, "costs", nil, 200), &teamBill) != nil || teamBill.Incomplete || teamBill.Summary.TokenNano != report.CostNano || teamBill.Summary.RuntimeNano != 0 || len(teamBill.Items) != 2*len(texts) {
		t.Fatal("provider cost conservation")
	}
	if !live && (!report.Pricing.OverBudget || !report.Pricing.BelowTarget || report.GrossNano >= 0) {
		t.Fatal("offline warnings")
	}
	t.Logf("TOTAL estimateNano=%d costNano=%d revenueNano=%d grossNano=%d grossBPS=%d monthCostMinor=%d suggestedMinor=%d", report.EstimatedNano, report.CostNano, report.RevenueNano, report.GrossNano, report.GrossBPS, report.Pricing.EstimatedMonthlyCostMinor, report.Pricing.RecommendedMinimumMinor)
	return append(secrets, pw)
}
