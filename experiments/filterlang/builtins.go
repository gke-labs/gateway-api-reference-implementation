// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package filterlang

type overloadKind int

const (
	overloadLen overloadKind = iota
	overloadAdd
	overloadOrder
	overloadEqual
	overloadIn
	overloadSlice
	overloadGet
	overloadMatch
	overloadDictKey
)

type deferredConstraint struct {
	kind                      overloadKind
	span                      Span
	target, auxiliary, result Type
}

var basicTypeNames = map[string]BasicType{
	"bool": TypeBool, "int": TypeInt, "str": TypeString, "None": TypeNone,
	"Request": TypeRequest, "Regex": TypeRegex, "PathTemplate": TypePathTemplate,
	"Match": TypeMatch, "Action": TypeAction,
}

var builtinFunctions = map[string]*Function{
	"url_query_escape":    {Parameters: []Type{TypeString}, Return: TypeString},
	"url_path_escape":     {Parameters: []Type{TypeString}, Return: TypeString},
	"url_segments_escape": {Parameters: []Type{TypeString}, Return: TypeString},
	"html_escape":         {Parameters: []Type{TypeString}, Return: TypeString},
	"str":                 {Parameters: []Type{TypeInt}, Return: TypeString},
	"range":               {Parameters: []Type{TypeInt}, Return: &List{Element: TypeInt}},
	"redirect":            {Parameters: []Type{TypeInt, TypeString}, Return: TypeAction},
	"respond":             {Parameters: []Type{TypeInt, TypeString, &Nullable{Inner: &Dict{Key: TypeString, Value: TypeString}}}, Return: TypeAction},
	"next":                {Return: TypeAction},
}

var requestFields = map[string]Type{
	"method": TypeString, "scheme": TypeString, "host": TypeString,
	"path": TypeString, "raw_query": TypeString,
	"query": &Dict{Key: TypeString, Value: TypeString}, "headers": &Dict{Key: TypeString, Value: TypeString},
}

type methodSignature struct {
	receiver   Type
	parameters []Type
	returnType Type
}

var uniqueMethods = map[string]methodSignature{
	"startswith":   {receiver: TypeString, parameters: []Type{TypeString}, returnType: TypeBool},
	"endswith":     {receiver: TypeString, parameters: []Type{TypeString}, returnType: TypeBool},
	"strip_prefix": {receiver: TypeString, parameters: []Type{TypeString}, returnType: &Nullable{Inner: TypeString}},
	"strip_suffix": {receiver: TypeString, parameters: []Type{TypeString}, returnType: &Nullable{Inner: TypeString}},
	"lower":        {receiver: TypeString, returnType: TypeString},
	"split":        {receiver: TypeString, parameters: []Type{TypeString}, returnType: &List{Element: TypeString}},
	"named":        {receiver: TypeMatch, parameters: []Type{TypeString}, returnType: &Nullable{Inner: TypeString}},
	"group":        {receiver: TypeMatch, parameters: []Type{TypeInt}, returnType: &Nullable{Inner: TypeString}},
}

func isBuiltinName(name string) bool {
	_, ok := builtinFunctions[name]
	return ok || name == "len" || name == "re_compile" || name == "path_template"
}

func (c *checker) deferConstraint(constraint deferredConstraint) {
	if c.err != nil {
		return
	}
	if !c.resolveConstraint(constraint) && c.err == nil {
		c.constraints = append(c.constraints, constraint)
	}
}

func (c *checker) solveConstraints() {
	for c.err == nil && len(c.constraints) > 0 {
		progressed := false
		remaining := c.constraints[:0]
		for _, constraint := range c.constraints {
			if c.resolveConstraint(constraint) {
				progressed = true
			} else if c.err != nil {
				return
			} else {
				remaining = append(remaining, constraint)
			}
		}
		c.constraints = remaining
		if !progressed {
			unresolved := c.constraints[0]
			c.fail(unresolved.span, "cannot resolve overloaded operation on %s; add an explicit type annotation", c.unifier.Normalize(unresolved.target))
		}
	}
}

func (c *checker) resolveConstraint(constraint deferredConstraint) bool {
	target := c.unifier.Normalize(constraint.target)
	if _, isVariable := target.(*TypeVariable); isVariable {
		return false
	}
	_, isList := target.(*List)
	_, isDict := target.(*Dict)
	switch constraint.kind {
	case overloadLen:
		if isList || isDict || target == TypeString {
			return true
		}
		c.fail(constraint.span, "'len' requires str, list, or dict, got %s", target)
	case overloadAdd:
		if isList || target == TypeInt || target == TypeString {
			return true
		}
		c.fail(constraint.span, "'+' requires int, str, or list, got %s", target)
	case overloadOrder:
		if target == TypeInt || target == TypeString {
			return true
		}
		c.fail(constraint.span, "ordering comparison requires int or str, got %s", target)
	case overloadEqual:
		return c.checkEquatable(target, constraint.span)
	case overloadIn:
		var expected Type
		switch container := target.(type) {
		case *List:
			expected = container.Element
		case *Dict:
			expected = container.Key
		default:
			if target != TypeString {
				c.fail(constraint.span, "'in' requires str, list, or dict, got %s", target)
				return false
			}
			expected = TypeString
		}
		c.assign(constraint.span, constraint.auxiliary, expected, "membership check")
		return c.err == nil
	case overloadSlice:
		if isList || target == TypeString {
			return true
		}
		c.fail(constraint.span, "slicing requires str or list, got %s", target)
	case overloadGet:
		var expectedKey, elementType Type
		switch container := target.(type) {
		case *List:
			expectedKey, elementType = TypeInt, container.Element
		case *Dict:
			expectedKey, elementType = container.Key, container.Value
		default:
			c.fail(constraint.span, "method 'get' requires list or dict, got %s", target)
			return false
		}
		c.assign(constraint.span, constraint.auxiliary, expectedKey, "method 'get' key mismatch")
		c.unify(constraint.span, constraint.result, c.unifier.MakeNullable(elementType), "method 'get' result")
		return c.err == nil
	case overloadMatch:
		if target == TypeRegex || target == TypePathTemplate {
			return true
		}
		c.fail(constraint.span, "method 'match' requires Regex or PathTemplate, got %s", target)
	case overloadDictKey:
		if target == TypeString || target == TypeInt {
			return true
		}
		c.fail(constraint.span, "dict key type must be str or int, got %s", target)
	default:
		c.fail(constraint.span, "unknown overload constraint")
	}
	return false
}

func (c *checker) checkEquatable(target Type, span Span) bool {
	switch value := c.unifier.Normalize(target).(type) {
	case *TypeVariable:
		return false
	case BasicType:
		if value == TypeBool || value == TypeInt || value == TypeString {
			return true
		}
	case *List:
		return c.checkEquatable(value.Element, span)
	case *Dict:
		return c.checkEquatable(value.Key, span) && c.checkEquatable(value.Value, span)
	case *Tuple:
		for _, element := range value.Elements {
			if !c.checkEquatable(element, span) {
				return false
			}
		}
		return true
	}
	c.fail(span, "equality comparison is not supported for %s", c.unifier.Normalize(target))
	return false
}
