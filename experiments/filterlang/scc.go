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

// computeSCCs returns strongly connected components of the function call graph
// in topological order with callees before callers using Tarjan's algorithm.
func (c *checker) computeSCCs(functionOrder []string) [][]string {
	adjacency := make(map[string][]string, len(functionOrder))
	for _, name := range functionOrder {
		declaration := c.declarations[name]
		blocked := make(map[string]bool, len(declaration.Parameters))
		for _, parameter := range declaration.Parameters {
			blocked[parameter.Name] = true
		}
		var callees []string
		collectFunctionCalls(declaration.Body, c.declarations, blocked, make(map[string]bool), &callees)
		adjacency[name] = callees
	}

	nextIndex := 0
	indices, lowLink, onStack := make(map[string]int), make(map[string]int), make(map[string]bool)
	var stack []string
	var components [][]string

	var visit func(string)
	visit = func(name string) {
		indices[name], lowLink[name] = nextIndex, nextIndex
		nextIndex++
		stack = append(stack, name)
		onStack[name] = true
		for _, callee := range adjacency[name] {
			if _, visited := indices[callee]; !visited {
				visit(callee)
				lowLink[name] = min(lowLink[name], lowLink[callee])
			} else if onStack[callee] {
				lowLink[name] = min(lowLink[name], indices[callee])
			}
		}
		if lowLink[name] == indices[name] {
			var component []string
			for {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				onStack[top] = false
				component = append(component, top)
				if top == name {
					break
				}
			}
			components = append(components, component)
		}
	}
	for _, name := range functionOrder {
		if _, visited := indices[name]; !visited {
			visit(name)
		}
	}
	return components
}

func collectFunctionCalls(statements []Statement, functions map[string]*FunctionDeclaration, blocked, seen map[string]bool, ordered *[]string) {
	var walk func(...Expression)
	walk = func(expressions ...Expression) {
		for _, expression := range expressions {
			switch node := expression.(type) {
			case *FStringExpression:
				walk(node.Parts...)
			case *ListLiteral:
				walk(node.Elements...)
			case *TupleLiteral:
				walk(node.Elements...)
			case *DictLiteral:
				for _, entry := range node.Entries {
					walk(entry.Key, entry.Value)
				}
			case *UnaryExpression:
				walk(node.Operand)
			case *BinaryExpression:
				walk(node.Left, node.Right)
			case *CallExpression:
				if identifier, ok := node.Callee.(*IdentifierExpression); ok {
					if _, isFunction := functions[identifier.Name]; isFunction && !blocked[identifier.Name] && !seen[identifier.Name] {
						seen[identifier.Name] = true
						*ordered = append(*ordered, identifier.Name)
					}
				} else {
					walk(node.Callee)
				}
				walk(node.Arguments...)
			case *AttributeExpression:
				walk(node.Object)
			case *SliceExpression:
				walk(node.Object, node.Start, node.End)
			}
		}
	}
	for _, statement := range statements {
		switch node := statement.(type) {
		case *AssignStatement:
			walk(node.Value)
		case *AttributeAssignStatement:
			walk(node.Object, node.Value)
		case *IndexAssignStatement:
			walk(node.Object, node.Index, node.Value)
		case *IfStatement:
			for _, branch := range node.Branches {
				walk(branch.Condition)
				collectFunctionCalls(branch.Body, functions, blocked, seen, ordered)
			}
			collectFunctionCalls(node.Else, functions, blocked, seen, ordered)
		case *ForStatement:
			walk(node.Iterable)
			collectFunctionCalls(node.Body, functions, blocked, seen, ordered)
		case *WhileStatement:
			walk(node.Condition)
			collectFunctionCalls(node.Body, functions, blocked, seen, ordered)
		case *ReturnStatement:
			walk(node.Value)
		}
	}
}
