package objectlock

import "testing"

func TestBindingExcludesCredentialsButPinsCustodyLocation(t *testing.T) {
	c := Config{Endpoint: "https://archive.invalid", Bucket: "approved", Region: "local", Access: "writer", Secret: "test"}
	a, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Access, c.Secret = "reader", "rotated"
	b, err := Open(c)
	if err != nil || b.Target() != a.Target() {
		t.Fatal("credential-specific route")
	}
	c.Bucket = "another"
	b, err = Open(c)
	if err != nil || b.Target() == a.Target() {
		t.Fatal("moved without reapproval")
	}
	for _, s := range []string{"http://example.invalid", "https://name:pass@archive.invalid", "https://archive.invalid?key=value", "https://archive.invalid/path"} {
		c.Endpoint = s
		if _, err = Open(c); err == nil {
			t.Fatal("accepted insecure endpoint")
		}
	}
}
