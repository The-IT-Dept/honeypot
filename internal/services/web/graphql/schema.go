package graphql

import "strings"

// Type is one of a schema's. References to it are written as GraphQL has them: "[Node!]!".
type Type struct {
	Name, Kind, About string // OBJECT, SCALAR, ENUM or INPUT_OBJECT
	Fields            []Field
	Values            []string // of an ENUM
}

// Field is one of an object's, or an argument.
type Field struct {
	Name, Type, About string
	Args              []Field
	// Get gives the value; without it the parent is a map that has it.
	Get func(args map[string]any) (any, error)
}

// Schema is what a server knows. Query comes first, then Mutation if it has any.
type Schema struct{ Types []Type }

// inside are the types that every server has, for questions about the schema itself.
var inside = []Type{
	{Name: "String", Kind: "SCALAR", About: "The `String` scalar type represents textual data, represented as UTF-8 character sequences. The String type is most often used by GraphQL to represent free-form human-readable text."},
	{Name: "Boolean", Kind: "SCALAR", About: "The `Boolean` scalar type represents `true` or `false`."},
	{Name: "ID", Kind: "SCALAR", About: "The `ID` scalar type represents a unique identifier, often used to refetch an object or as key for a cache. The ID type appears in a JSON response as a String; however, it is not intended to be human-readable. When expected as an input type, any string (such as `\"4\"`) or integer (such as `4`) input value will be accepted as an ID."},
	{Name: "Int", Kind: "SCALAR", About: "The `Int` scalar type represents non-fractional signed whole numeric values. Int can represent values between -(2^31) and 2^31 - 1."},
	{Name: "__Schema", Kind: "OBJECT", About: "A GraphQL Schema defines the capabilities of a GraphQL server. It exposes all available types and directives on the server, as well as the entry points for query, mutation, and subscription operations.", Fields: []Field{
		{Name: "description", Type: "String"}, {Name: "types", Type: "[__Type!]!", About: "A list of all types supported by this server."}, {Name: "queryType", Type: "__Type!", About: "The type that query operations will be rooted at."},
		{Name: "mutationType", Type: "__Type", About: "If this server supports mutation, the type that mutation operations will be rooted at."}, {Name: "subscriptionType", Type: "__Type", About: "If this server support subscription, the type that subscription operations will be rooted at."}, {Name: "directives", Type: "[__Directive!]!", About: "A list of all directives supported by this server."}}},
	{Name: "__Type", Kind: "OBJECT", About: "The fundamental unit of any GraphQL Schema is the type. There are many kinds of types in GraphQL as represented by the `__TypeKind` enum.\n\nDepending on the kind of a type, certain fields describe information about that type. Scalar types provide no information beyond a name, description and optional `specifiedByURL`, while Enum types provide their values. Object and Interface types provide the fields they describe. Abstract types, Union and Interface, provide the Object types possible at runtime. List and NonNull types compose other types.", Fields: []Field{
		{Name: "kind", Type: "__TypeKind!"}, {Name: "name", Type: "String"}, {Name: "description", Type: "String"}, {Name: "specifiedByURL", Type: "String"}, {Name: "fields", Type: "[__Field!]", Args: []Field{{Name: "includeDeprecated", Type: "Boolean"}}}, {Name: "interfaces", Type: "[__Type!]"}, {Name: "possibleTypes", Type: "[__Type!]"},
		{Name: "enumValues", Type: "[__EnumValue!]", Args: []Field{{Name: "includeDeprecated", Type: "Boolean"}}}, {Name: "inputFields", Type: "[__InputValue!]", Args: []Field{{Name: "includeDeprecated", Type: "Boolean"}}}, {Name: "ofType", Type: "__Type"}, {Name: "isOneOf", Type: "Boolean"}}},
	{Name: "__TypeKind", Kind: "ENUM", About: "An enum describing what kind of type a given `__Type` is.", Values: strings.Fields("SCALAR OBJECT INTERFACE UNION ENUM INPUT_OBJECT LIST NON_NULL")},
	{Name: "__Field", Kind: "OBJECT", About: "Object and Interface types are described by a list of Fields, each of which has a name, potentially a list of arguments, and a return type.", Fields: []Field{
		{Name: "name", Type: "String!"}, {Name: "description", Type: "String"}, {Name: "args", Type: "[__InputValue!]!", Args: []Field{{Name: "includeDeprecated", Type: "Boolean"}}}, {Name: "type", Type: "__Type!"}, {Name: "isDeprecated", Type: "Boolean!"}, {Name: "deprecationReason", Type: "String"}}},
	{Name: "__InputValue", Kind: "OBJECT", About: "Arguments provided to Fields or Directives and the input fields of an InputObject are represented as Input Values which describe their type and optionally a default value.", Fields: []Field{
		{Name: "name", Type: "String!"}, {Name: "description", Type: "String"}, {Name: "type", Type: "__Type!"}, {Name: "defaultValue", Type: "String", About: "A GraphQL-formatted string representing the default value for this input value."}, {Name: "isDeprecated", Type: "Boolean!"}, {Name: "deprecationReason", Type: "String"}}},
	{Name: "__EnumValue", Kind: "OBJECT", About: "One possible value for a given Enum. Enum values are unique values, not a placeholder for a string or numeric value. However an Enum value is returned in a JSON response as a string.", Fields: []Field{
		{Name: "name", Type: "String!"}, {Name: "description", Type: "String"}, {Name: "isDeprecated", Type: "Boolean!"}, {Name: "deprecationReason", Type: "String"}}},
	{Name: "__Directive", Kind: "OBJECT", About: "A Directive provides a way to describe alternate runtime execution and type validation behavior in a GraphQL document.\n\nIn some cases, you need to provide options to alter GraphQL's execution behavior in ways field arguments will not suffice, such as conditionally including or skipping a field. Directives provide this by describing additional information to the executor.", Fields: []Field{
		{Name: "name", Type: "String!"}, {Name: "description", Type: "String"}, {Name: "isRepeatable", Type: "Boolean!"}, {Name: "locations", Type: "[__DirectiveLocation!]!"}, {Name: "args", Type: "[__InputValue!]!", Args: []Field{{Name: "includeDeprecated", Type: "Boolean"}}}}},
	{Name: "__DirectiveLocation", Kind: "ENUM", About: "A Directive can be adjacent to many parts of the GraphQL language, a __DirectiveLocation describes one such possible adjacencies.", Values: strings.Fields("QUERY MUTATION SUBSCRIPTION FIELD FRAGMENT_DEFINITION FRAGMENT_SPREAD INLINE_FRAGMENT VARIABLE_DEFINITION SCHEMA SCALAR OBJECT FIELD_DEFINITION ARGUMENT_DEFINITION INTERFACE UNION ENUM ENUM_VALUE INPUT_OBJECT INPUT_FIELD_DEFINITION")},
}

func (s *Schema) find(name string) *Type {
	for i := range s.Types {
		if s.Types[i].Name == name {
			return &s.Types[i]
		}
	}
	for i := range inside {
		if inside[i].Name == name {
			return &inside[i]
		}
	}
	return nil
}

func (t *Type) field(name string) *Field {
	for i := range t.Fields {
		if t.Fields[i].Name == name {
			return &t.Fields[i]
		}
	}
	return nil
}

// bare is the name in a reference.
func bare(ref string) string { return strings.Trim(ref, "[]!") }

// typeRef is a type as the schema tells of it; the others are what a type has.
type typeRef string

func (s *Schema) schema() map[string]any {
	var all []any
	for _, l := range [][]Type{s.Types, inside} {
		for _, t := range l {
			all = append(all, typeRef(t.Name))
		}
	}
	var changes any
	if s.find("Mutation") != nil {
		changes = typeRef("Mutation")
	}
	when := func(what string) []any {
		return []any{map[string]any{"name": "if", "description": what + " when true.", "type": typeRef("Boolean!"), "defaultValue": nil, "isDeprecated": false, "deprecationReason": nil}}
	}
	at := []any{"FIELD", "FRAGMENT_SPREAD", "INLINE_FRAGMENT"}
	return map[string]any{"description": nil, "queryType": typeRef("Query"), "mutationType": changes, "subscriptionType": nil, "types": all, "directives": []any{
		map[string]any{"name": "include", "description": "Directs the executor to include this field or fragment only when the `if` argument is true.", "isRepeatable": false, "locations": at, "args": when("Included")},
		map[string]any{"name": "skip", "description": "Directs the executor to skip this field or fragment when the `if` argument is true.", "isRepeatable": false, "locations": at, "args": when("Skipped")},
	}}
}

// about is a field of __Type for the type that a reference names.
func (s *Schema) about(ref typeRef, field string) any {
	r := string(ref)
	kind, of := "", ""
	switch {
	case strings.HasSuffix(r, "!"):
		kind, of = "NON_NULL", r[:len(r)-1]
	case strings.HasPrefix(r, "["):
		kind, of = "LIST", r[1:len(r)-1]
	}
	if kind != "" {
		switch field {
		case "kind":
			return kind
		case "ofType":
			return typeRef(of)
		}
		return nil
	}
	t := s.find(r)
	if t == nil {
		return nil
	}
	fields := func(l []Field) []any {
		out := []any{}
		for _, f := range l {
			out = append(out, map[string]any{"name": f.Name, "description": orNil(f.About), "args": inputs(f.Args), "type": typeRef(f.Type), "isDeprecated": false, "deprecationReason": nil})
		}
		return out
	}
	switch field {
	case "kind":
		return t.Kind
	case "name":
		return t.Name
	case "description":
		return orNil(t.About)
	case "fields":
		if t.Kind == "OBJECT" {
			return fields(t.Fields)
		}
	case "interfaces":
		if t.Kind == "OBJECT" {
			return []any{}
		}
	case "inputFields":
		if t.Kind == "INPUT_OBJECT" {
			return inputs(t.Fields)
		}
	case "enumValues":
		if t.Kind == "ENUM" {
			out := []any{}
			for _, v := range t.Values {
				out = append(out, map[string]any{"name": v, "description": nil, "isDeprecated": false, "deprecationReason": nil})
			}
			return out
		}
	}
	return nil
}

func inputs(l []Field) []any {
	out := []any{}
	for _, f := range l {
		out = append(out, map[string]any{"name": f.Name, "description": orNil(f.About), "type": typeRef(f.Type), "defaultValue": nil, "isDeprecated": false, "deprecationReason": nil})
	}
	return out
}

func orNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}
