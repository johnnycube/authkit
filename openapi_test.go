package authkit

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestOpenAPIMatchesRoutes keeps api/openapi.yaml and the mux in step.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	raw, err := os.ReadFile("api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		OpenAPI string                    `yaml:"openapi"`
		Paths   map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.1") {
		t.Fatalf("openapi %q", doc.OpenAPI)
	}
	var spec []string
	for path, ops := range doc.Paths {
		for method := range ops {
			spec = append(spec, strings.ToUpper(method)+" "+path)
		}
	}
	a := &Auth{}
	var code []string
	for _, rt := range a.routeTable() {
		code = append(code, rt.pattern)
	}
	slices.Sort(spec)
	slices.Sort(code)
	if !slices.Equal(spec, code) {
		t.Fatalf("spec and routes differ\nspec: %v\ncode: %v", spec, code)
	}
	// Every $ref points at a defined component.
	for _, m := range regexp.MustCompile(`\$ref: "#/components/(\w+)/(\w+)"`).FindAllStringSubmatch(string(raw), -1) {
		if !strings.Contains(string(raw), "\n    "+m[2]+":") {
			t.Errorf("undefined %s/%s", m[1], m[2])
		}
	}
}

// TestOpenAPICSRFRequirement checks that every state-changing operation, and only those, declares the csrf scheme,
// and that no object schema is left open by accident.
func TestOpenAPICSRFRequirement(t *testing.T) {
	raw, err := os.ReadFile("api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			Security []map[string][]string `yaml:"security"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for path, ops := range doc.Paths {
		for method, op := range ops {
			has := false
			for _, req := range op.Security {
				_, ok := req["csrf"]
				has = has || ok
			}
			if has != (method != "get") {
				t.Errorf("%s %s: csrf requirement %v", method, path, has)
			}
		}
	}
	var tree any
	_ = yaml.Unmarshal(raw, &tree)
	var walk func(any, string)
	walk = func(n any, at string) {
		switch v := n.(type) {
		case map[string]any:
			if v["type"] == "object" && v["properties"] == nil && v["additionalProperties"] == nil && v["allOf"] == nil {
				t.Errorf("object without properties or additionalProperties at %s", at)
			}
			for k, c := range v {
				walk(c, at+"/"+k)
			}
		case []any:
			for _, c := range v {
				walk(c, at+"[]")
			}
		}
	}
	walk(tree, "")
}
