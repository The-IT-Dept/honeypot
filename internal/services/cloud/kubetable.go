package cloud

import (
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// kubeTable is what kubectl asks for: rows for a terminal.
func kubeTable(r *web.Req, x resource, l []kobj) web.O {
	cols := cluster.Columns(x.Name)
	defs, rows := web.A{}, web.A{}
	for _, c := range cols {
		kind := "string"
		if len(l) > 0 {
			if _, ok := c.Cell(l[0], r.Now).(int); ok {
				kind = "integer"
			}
		}
		defs = append(defs, web.O{"name", c.Name, "type", kind, "format", pick(c.Name == "Name", "name", ""), "description", "", "priority", pick(c.Wide, 1, 0)})
	}
	for _, k := range l {
		cells := web.A{}
		for _, c := range cols {
			cells = append(cells, c.Cell(k, r.Now))
		}
		rows = append(rows, web.O{"cells", cells, "object", web.O{"kind", "PartialObjectMetadata", "apiVersion", "meta.k8s.io/v1", "metadata", web.At(k.Obj, "metadata")}})
	}
	return web.O{"kind", "Table", "apiVersion", "meta.k8s.io/v1", "metadata", web.O{"resourceVersion", kubeRev(r.M, r.Now)}, "columnDefinitions", defs, "rows", rows}
}
