package main

import (
	"encoding/json"
	"os"
)

// Minimal OpenGraph payload shape. Confirm field names against the OpenGraph
// schema version your BloodHound instance expects before shipping.

type ref struct {
	Value   string `json:"value"`
	MatchBy string `json:"match_by"`
}

type node struct {
	ID         string         `json:"id"`
	Kinds      []string       `json:"kinds"`
	Properties map[string]any `json:"properties"`
}

type edge struct {
	Kind       string         `json:"kind"`
	Start      ref            `json:"start"`
	End        ref            `json:"end"`
	Properties map[string]any `json:"properties"`
}

type graph struct {
	Nodes []node `json:"nodes"`
	Edges []edge `json:"edges"`
}

type metadata struct {
	SourceKind string `json:"source_kind"`
}

type payload struct {
	Metadata metadata `json:"metadata"`
	Graph    graph    `json:"graph"`
}

func writePayload(path string, p payload) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false) // keep &, <, > readable in names/UPNs/alert titles
	return enc.Encode(p)
}
