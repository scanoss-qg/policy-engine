package api

import (
	"sort"

	"github.com/gin-gonic/gin"

	"github.com/scanoss/policy-engine/internal/ir"
)

type subjectEntry struct {
	Path string `json:"path"`
	Type string `json:"type"`
}

type operatorEntry struct {
	Name         string   `json:"name"`
	SubjectTypes []string `json:"subjectTypes"`
	ValueTypes   []string `json:"valueTypes"`
	Resolution   string   `json:"resolution"`
}

type resolutionEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func subjectsList() []subjectEntry {
	out := make([]subjectEntry, 0, len(ir.SubjectCatalog))
	for path, t := range ir.SubjectCatalog {
		out = append(out, subjectEntry{Path: path, Type: string(t)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func operatorsList() []operatorEntry {
	out := make([]operatorEntry, 0, len(ir.OperatorCatalog))
	for name, spec := range ir.OperatorCatalog {
		out = append(out, operatorEntry{
			Name:         name,
			SubjectTypes: stringifyTypes(spec.Subject),
			ValueTypes:   stringifyTypes(spec.ValueType),
			Resolution:   string(spec.Resolution),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func resolutionsList() []resolutionEntry {
	out := make([]resolutionEntry, 0, len(ir.ResolutionCatalog))
	for name, spec := range ir.ResolutionCatalog {
		out = append(out, resolutionEntry{Name: name, Description: spec.Description})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func stringifyTypes(types []ir.SubjectType) []string {
	out := make([]string, 0, len(types))
	for _, t := range types {
		out = append(out, string(t))
	}
	return out
}

func (s *server) catalogs(c *gin.Context) {
	c.JSON(200, gin.H{
		"subjects":    subjectsList(),
		"operators":   operatorsList(),
		"resolutions": resolutionsList(),
	})
}

func (s *server) catalogSubjects(c *gin.Context) {
	c.JSON(200, gin.H{"subjects": subjectsList()})
}

func (s *server) catalogOperators(c *gin.Context) {
	c.JSON(200, gin.H{"operators": operatorsList()})
}

func (s *server) catalogResolutions(c *gin.Context) {
	c.JSON(200, gin.H{"resolutions": resolutionsList()})
}
