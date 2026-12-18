package scim

import (
	"encoding/json"
	"testing"
)

func TestParseFilter(t *testing.T) {
	cases := []struct {
		in     string
		attr   string
		value  string
		wantOK bool
	}{
		{`userName eq "alice"`, "userName", "alice", true},
		{`USERNAME EQ "bob"`, "USERNAME", "bob", true},
		{`externalId eq "ext-001"`, "externalId", "ext-001", true},
		{`displayName eq "Team A"`, "displayName", "Team A", true},
		{`userName sw "a"`, "", "", false}, // 不支持 sw
		{`userName co "a"`, "", "", false},
		{``, "", "", false},
		{`userName`, "", "", false},
	}
	for _, c := range cases {
		attr, value, ok := ParseFilter(c.in)
		if ok != c.wantOK {
			t.Errorf("ParseFilter(%q) ok=%v, want %v", c.in, ok, c.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if attr != c.attr || value != c.value {
			t.Errorf("ParseFilter(%q) = (%q,%q), want (%q,%q)", c.in, attr, value, c.attr, c.value)
		}
	}
}

func TestNormalizePath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`userName`, "userName"},
		{`urn:ietf:params:scim:schemas:core:2.0:User:userName`, "userName"},
		{`name.givenName`, "name.givenName"},
		{`emails[type eq "work"].value`, "emails.value"},
		{`  displayName  `, "displayName"},
		{``, ""},
	}
	for _, c := range cases {
		if got := NormalizePath(c.in); got != c.want {
			t.Errorf("NormalizePath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestPatchOpOp_Supported(t *testing.T) {
	for _, op := range []string{"add", "replace", "remove", "Add", "REPLACE", " replace "} {
		if !(PatchOpOp{Op: op}).Supported() {
			t.Errorf("PatchOpOp{Op:%q}.Supported() = false, want true", op)
		}
	}
	for _, op := range []string{"", "move", "copy", "test", "bogus"} {
		if (PatchOpOp{Op: op}).Supported() {
			t.Errorf("PatchOpOp{Op:%q}.Supported() = true, want false", op)
		}
	}
}

func TestNewListResponse(t *testing.T) {
	items := []string{"a", "b"}
	resp := NewListResponse(items, 10, 1, len(items))

	if resp.Schemas[0] != SchemaListResponse {
		t.Errorf("schemas = %v", resp.Schemas)
	}
	if resp.TotalResults != 10 || resp.StartIndex != 1 || resp.ItemsPerPage != 2 {
		t.Errorf("unexpected paging: %+v", resp)
	}

	// nil 输入应规整为空数组（JSON 里是 [] 而不是 null）
	resp = NewListResponse[string](nil, 0, 1, 0)
	b, _ := json.Marshal(resp)
	if string(b) == "" {
		t.Fatal("empty marshal")
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	if string(m["Resources"]) != "[]" {
		t.Errorf("Resources = %s, want []", m["Resources"])
	}
}

func TestNewError(t *testing.T) {
	e := NewError("404", "user not found", ErrTypeNoTarget)
	if e.Status != "404" || e.Detail != "user not found" || e.ScimTyp != ErrTypeNoTarget {
		t.Errorf("unexpected error: %+v", e)
	}
	if e.Schemas[0] != SchemaError {
		t.Errorf("schemas = %v", e.Schemas)
	}
}

func TestUserJSONRoundTrip(t *testing.T) {
	active := true
	u := User{
		Schemas:    []string{SchemaUser},
		ID:         "42",
		ExternalID: "ext-42",
		UserName:   "alice",
		DisplayName: "Alice A",
		Name:       &Name{GivenName: "Alice", FamilyName: "A"},
		Emails:     []Email{{Value: "alice@example.com", Type: "work", Primary: true}},
		Active:     &active,
		Meta:       &Meta{ResourceType: "User"},
	}

	b, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	var out User
	if err = json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.UserName != "alice" || out.ID != "42" || out.ExternalID != "ext-42" {
		t.Errorf("round trip mismatch: %+v", out)
	}
	if out.Active == nil || !*out.Active {
		t.Errorf("active not preserved")
	}
	if len(out.Emails) != 1 || out.Emails[0].Value != "alice@example.com" {
		t.Errorf("emails mismatch: %+v", out.Emails)
	}
}

func TestBuildLocation(t *testing.T) {
	if got := BuildLocation("/scim/v2", "Users", "42"); got != "/scim/v2/Users/42" {
		t.Errorf("BuildLocation = %q", got)
	}
	if got := BuildLocation("/scim/v2/", "Users", "42"); got != "/scim/v2/Users/42" {
		t.Errorf("BuildLocation trailing slash = %q", got)
	}
}
