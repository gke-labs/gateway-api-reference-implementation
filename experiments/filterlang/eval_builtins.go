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

import (
	"errors"
	"fmt"
	"html"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

var defaultBuiltins = buildDefaultBuiltins()

func buildDefaultBuiltins() *Builtins {
	builtins := NewBuiltins()
	element, key, value := &TypeVariable{ID: 0}, &TypeVariable{ID: 0}, &TypeVariable{ID: 1}
	nullableString := &Nullable{Inner: TypeString}
	nullableMatch := &Nullable{Inner: TypeMatch}
	stringList := &List{Element: TypeString}
	optionalHeaders := &Nullable{Inner: &Const{Inner: &Dict{Key: TypeString, Value: TypeString}}}

	defaultFunctions := map[string]BuiltinFunction{
		"len": {
			Overloads: []*Function{
				{Parameters: []Type{TypeString}, Return: TypeInt},
				{Parameters: []Type{&Const{Inner: &List{Element: element}}}, Return: TypeInt},
				{Parameters: []Type{&Const{Inner: &Dict{Key: key, Value: value}}}, Return: TypeInt},
			},
			Eval: evalLen,
		},
		"str":                 {Signature: &Function{Parameters: []Type{TypeInt}, Return: TypeString}, Eval: evalStr},
		"range":               {Signature: &Function{Parameters: []Type{TypeInt}, Return: &List{Element: TypeInt}}, Eval: evalRange},
		"url_query_escape":    {Signature: &Function{Parameters: []Type{TypeString}, Return: TypeString}, Eval: makeEscapeFunction("url_query_escape", url.QueryEscape)},
		"url_path_escape":     {Signature: &Function{Parameters: []Type{TypeString}, Return: TypeString}, Eval: makeEscapeFunction("url_path_escape", url.PathEscape)},
		"url_segments_escape": {Signature: &Function{Parameters: []Type{TypeString}, Return: TypeString}, Eval: makeEscapeFunction("url_segments_escape", escapeURLSegments)},
		"html_escape":         {Signature: &Function{Parameters: []Type{TypeString}, Return: TypeString}, Eval: makeEscapeFunction("html_escape", html.EscapeString)},
		"redirect":            {Signature: &Function{Parameters: []Type{TypeInt, TypeString}, Return: TypeAction}, Eval: evalRedirect},
		"respond":             {Signature: &Function{Parameters: []Type{TypeInt, TypeString, optionalHeaders}, Return: TypeAction}, Eval: evalRespond},
		"next":                {Signature: &Function{Return: TypeAction}, Eval: evalNext},
		"re_compile":          {Signature: &Function{Parameters: []Type{TypeString}, Return: TypeRegex}, RequireStringLiteral: true},
		"path_template":       {Signature: &Function{Parameters: []Type{TypeString}, Return: TypePathTemplate}, RequireStringLiteral: true},
	}
	for name, function := range defaultFunctions {
		builtins.RegisterFunction(name, function)
	}

	defaultMethods := []struct {
		name   string
		method BuiltinMethod
	}{
		{"startswith", BuiltinMethod{Receiver: TypeString, Parameters: []Type{TypeString}, Return: TypeBool, Eval: evalStringStartsWith}},
		{"endswith", BuiltinMethod{Receiver: TypeString, Parameters: []Type{TypeString}, Return: TypeBool, Eval: evalStringEndsWith}},
		{"strip_prefix", BuiltinMethod{Receiver: TypeString, Parameters: []Type{TypeString}, Return: nullableString, Eval: evalStringStripPrefix}},
		{"strip_suffix", BuiltinMethod{Receiver: TypeString, Parameters: []Type{TypeString}, Return: nullableString, Eval: evalStringStripSuffix}},
		{"lower", BuiltinMethod{Receiver: TypeString, Return: TypeString, Eval: evalStringLower}},
		{"split", BuiltinMethod{Receiver: TypeString, Parameters: []Type{TypeString}, Return: stringList, Eval: evalStringSplit}},
		{"get", BuiltinMethod{Receiver: &List{Element: element}, Parameters: []Type{TypeInt}, Return: &Nullable{Inner: element}, Eval: evalListGet}},
		{"get", BuiltinMethod{Receiver: &Dict{Key: key, Value: value}, Parameters: []Type{key}, Return: &Nullable{Inner: value}, Eval: evalDictGet}},
		{"match", BuiltinMethod{Receiver: TypeRegex, Parameters: []Type{TypeString}, Return: nullableMatch}},
		{"match", BuiltinMethod{Receiver: TypePathTemplate, Parameters: []Type{TypeString}, Return: nullableMatch}},
		{"named", BuiltinMethod{Receiver: TypeMatch, Parameters: []Type{TypeString}, Return: nullableString}},
		{"group", BuiltinMethod{Receiver: TypeMatch, Parameters: []Type{TypeInt}, Return: nullableString}},
	}
	for _, entry := range defaultMethods {
		builtins.RegisterMethod(entry.name, entry.method)
	}
	for name, field := range defaultRequestFields {
		builtins.RegisterField(name, field)
	}
	return builtins
}

func evalLen(_ *Budget, args []Value) (Value, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("len expects 1 argument, got %d", len(args))
	}
	switch target := args[0].(type) {
	case StringValue:
		return IntValue(utf8.RuneCountInString(string(target))), nil
	case *ListValue:
		return IntValue(len(target.elements)), nil
	case *DictValue:
		return IntValue(len(target.items)), nil
	default:
		return nil, fmt.Errorf("len does not support %s", valueTypeName(args[0]))
	}
}

func evalStr(budget *Budget, args []Value) (Value, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("str expects 1 argument, got %d", len(args))
	}
	number, ok := args[0].(IntValue)
	if !ok {
		return nil, fmt.Errorf("str expects int, got %s", valueTypeName(args[0]))
	}
	formatted := strconv.FormatInt(int64(number), 10)
	if err := budget.AllocString(len(formatted)); err != nil {
		return nil, err
	}
	return StringValue(formatted), nil
}

func evalRange(budget *Budget, args []Value) (Value, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("range expects 1 argument, got %d", len(args))
	}
	stop, ok := args[0].(IntValue)
	if !ok {
		return nil, fmt.Errorf("range expects int, got %s", valueTypeName(args[0]))
	}
	if stop <= 0 {
		if err := budget.AllocList(0); err != nil {
			return nil, err
		}
		return &ListValue{}, nil
	}
	if int64(stop) > int64(budget.maxRangeLen) {
		return nil, fmt.Errorf("%w: range length %d exceeds limit of %d", ErrBudgetExceeded, stop, budget.maxRangeLen)
	}
	count := int(stop)
	if err := budget.AllocList(count); err != nil {
		return nil, err
	}
	elements := make([]Value, count)
	for i := range count {
		elements[i] = IntValue(i)
	}
	return &ListValue{elements: elements}, nil
}

func evalListGet(_ *Budget, receiver Value, args []Value) (Value, error) {
	target, ok := receiver.(*ListValue)
	if !ok {
		return nil, fmt.Errorf("list.get expects list receiver, got %s", valueTypeName(receiver))
	}
	if len(args) != 1 {
		return nil, fmt.Errorf("invalid call list.get with %d arguments", len(args))
	}
	index, ok := args[0].(IntValue)
	if !ok {
		return nil, fmt.Errorf("list.get expects int, got %s", valueTypeName(args[0]))
	}
	if index < 0 || int64(index) >= int64(len(target.elements)) {
		return None, nil
	}
	return target.elements[index], nil
}

func evalDictGet(_ *Budget, receiver Value, args []Value) (Value, error) {
	target, ok := receiver.(*DictValue)
	if !ok {
		return nil, fmt.Errorf("dict.get expects dict receiver, got %s", valueTypeName(receiver))
	}
	if len(args) != 1 {
		return nil, fmt.Errorf("invalid call dict.get with %d arguments", len(args))
	}
	if !isDictKey(args[0]) {
		return nil, fmt.Errorf("dict key must be str or int, got %s", valueTypeName(args[0]))
	}
	if value, found := target.Get(args[0]); found {
		return value, nil
	}
	return None, nil
}

func stringReceiverAndArgument(method string, receiver Value, args []Value) (string, string, error) {
	text, ok := receiver.(StringValue)
	if !ok {
		return "", "", fmt.Errorf("str.%s expects str receiver, got %s", method, valueTypeName(receiver))
	}
	operand, err := singleStringArgument("str."+method, args)
	if err != nil {
		return "", "", err
	}
	return string(text), operand, nil
}

func evalStringLower(budget *Budget, receiver Value, args []Value) (Value, error) {
	textValue, ok := receiver.(StringValue)
	if !ok {
		return nil, fmt.Errorf("str.lower expects str receiver, got %s", valueTypeName(receiver))
	}
	if len(args) != 0 {
		return nil, fmt.Errorf("str.lower expects 0 arguments, got %d", len(args))
	}
	text := string(textValue)
	if err := budget.CheckStringBytes(len(text)); err != nil {
		return nil, err
	}
	if err := budget.ChargeScanBytes(len(text)); err != nil {
		return nil, err
	}
	if len(text) > budget.maxAllocBytes-budget.allocBytesUsed {
		return nil, fmt.Errorf("%w: allocation limit of %d bytes exceeded", ErrBudgetExceeded, budget.maxAllocBytes)
	}
	lowered := strings.ToLower(text)
	if err := budget.AllocString(len(lowered)); err != nil {
		return nil, err
	}
	return StringValue(lowered), nil
}

func evalStringStartsWith(_ *Budget, receiver Value, args []Value) (Value, error) {
	text, prefix, err := stringReceiverAndArgument("startswith", receiver, args)
	if err != nil {
		return nil, err
	}
	return BoolValue(strings.HasPrefix(text, prefix)), nil
}

func evalStringEndsWith(_ *Budget, receiver Value, args []Value) (Value, error) {
	text, suffix, err := stringReceiverAndArgument("endswith", receiver, args)
	if err != nil {
		return nil, err
	}
	return BoolValue(strings.HasSuffix(text, suffix)), nil
}

func evalStringStripPrefix(budget *Budget, receiver Value, args []Value) (Value, error) {
	text, prefix, err := stringReceiverAndArgument("strip_prefix", receiver, args)
	if err != nil {
		return nil, err
	}
	after, found := strings.CutPrefix(text, prefix)
	if !found {
		return None, nil
	}
	if err := budget.AllocString(len(after)); err != nil {
		return nil, err
	}
	return StringValue(after), nil
}

func evalStringStripSuffix(budget *Budget, receiver Value, args []Value) (Value, error) {
	text, suffix, err := stringReceiverAndArgument("strip_suffix", receiver, args)
	if err != nil {
		return nil, err
	}
	before, found := strings.CutSuffix(text, suffix)
	if !found {
		return None, nil
	}
	if err := budget.AllocString(len(before)); err != nil {
		return nil, err
	}
	return StringValue(before), nil
}

func evalStringSplit(budget *Budget, receiver Value, args []Value) (Value, error) {
	text, separator, err := stringReceiverAndArgument("split", receiver, args)
	if err != nil {
		return nil, err
	}
	if separator == "" {
		return nil, errors.New("str.split separator must not be empty")
	}
	if err := budget.ChargeScanBytes(len(text)); err != nil {
		return nil, err
	}
	count := 1
	for remaining := text; ; {
		position := strings.Index(remaining, separator)
		if position < 0 {
			break
		}
		count++
		if err := budget.checkCollectionLen(count); err != nil {
			return nil, err
		}
		remaining = remaining[position+len(separator):]
	}
	if err := budget.AllocList(count); err != nil {
		return nil, err
	}
	parts := strings.SplitN(text, separator, count)
	elements := make([]Value, len(parts))
	for i, part := range parts {
		elements[i] = StringValue(part)
	}
	return &ListValue{elements: elements}, nil
}
