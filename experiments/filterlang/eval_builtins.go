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
	"strconv"
	"strings"
	"unicode/utf8"
)

func (s *evalState) evalBuiltin(name string, args []Value) (Value, error) {
	if name != "len" && name != "str" && name != "range" {
		return nil, fmt.Errorf("undefined function %q", name)
	}
	if len(args) != 1 {
		return nil, fmt.Errorf("%s expects 1 argument, got %d", name, len(args))
	}
	switch name {
	case "len":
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
	case "str":
		number, ok := args[0].(IntValue)
		if !ok {
			return nil, fmt.Errorf("str expects int, got %s", valueTypeName(args[0]))
		}
		formatted := strconv.FormatInt(int64(number), 10)
		if err := s.budget.AllocString(len(formatted)); err != nil {
			return nil, err
		}
		return StringValue(formatted), nil
	default:
		stop, ok := args[0].(IntValue)
		if !ok {
			return nil, fmt.Errorf("range expects int, got %s", valueTypeName(args[0]))
		}
		if stop <= 0 {
			if err := s.budget.AllocList(0); err != nil {
				return nil, err
			}
			return &ListValue{}, nil
		}
		if int64(stop) > int64(s.budget.maxRangeLen) {
			return nil, fmt.Errorf("%w: range length %d exceeds limit of %d", ErrBudgetExceeded, stop, s.budget.maxRangeLen)
		}
		count := int(stop)
		if err := s.budget.AllocList(count); err != nil {
			return nil, err
		}
		elements := make([]Value, count)
		for i := range count {
			elements[i] = IntValue(i)
		}
		return &ListValue{elements: elements}, nil
	}
}

func (s *evalState) evalMethod(receiver Value, method string, args []Value) (Value, error) {
	switch target := receiver.(type) {
	case StringValue:
		return s.evalStringMethod(string(target), method, args)
	case *ListValue:
		if method != "get" || len(args) != 1 {
			return nil, fmt.Errorf("invalid call list.%s with %d arguments", method, len(args))
		}
		index, ok := args[0].(IntValue)
		if !ok {
			return nil, fmt.Errorf("list.get expects int, got %s", valueTypeName(args[0]))
		}
		if index < 0 || int64(index) >= int64(len(target.elements)) {
			return None, nil
		}
		return target.elements[index], nil
	case *DictValue:
		if method != "get" || len(args) != 1 {
			return nil, fmt.Errorf("invalid call dict.%s with %d arguments", method, len(args))
		}
		if !isDictKey(args[0]) {
			return nil, fmt.Errorf("dict key must be str or int, got %s", valueTypeName(args[0]))
		}
		if value, found := target.Get(args[0]); found {
			return value, nil
		}
		return None, nil
	case HostValue:
		if target.Object == nil {
			return nil, fmt.Errorf("host has no method %q", method)
		}
		result, found, err := target.Object.CallMethod(s.budget, method, args)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("type %s has no method %q", target.TypeName(), method)
		}
		return result, nil
	default:
		return nil, fmt.Errorf("type %s has no method %q", valueTypeName(receiver), method)
	}
}

func (s *evalState) evalStringMethod(text, method string, args []Value) (Value, error) {
	if method == "lower" {
		if len(args) != 0 {
			return nil, fmt.Errorf("str.lower expects 0 arguments, got %d", len(args))
		}
		if err := s.budget.CheckStringBytes(len(text)); err != nil {
			return nil, err
		}
		if err := s.budget.ChargeScanBytes(len(text)); err != nil {
			return nil, err
		}
		if len(text) > s.budget.maxAllocBytes-s.budget.allocBytesUsed {
			return nil, fmt.Errorf("%w: allocation limit of %d bytes exceeded", ErrBudgetExceeded, s.budget.maxAllocBytes)
		}
		lowered := strings.ToLower(text)
		if err := s.budget.AllocString(len(lowered)); err != nil {
			return nil, err
		}
		return StringValue(lowered), nil
	}
	if len(args) != 1 {
		return nil, fmt.Errorf("str.%s expects 1 argument, got %d", method, len(args))
	}
	argument, ok := args[0].(StringValue)
	if !ok {
		return nil, fmt.Errorf("str.%s expects str, got %s", method, valueTypeName(args[0]))
	}
	operand := string(argument)
	switch method {
	case "startswith":
		return BoolValue(strings.HasPrefix(text, operand)), nil
	case "endswith":
		return BoolValue(strings.HasSuffix(text, operand)), nil
	case "strip_prefix":
		after, found := strings.CutPrefix(text, operand)
		if !found {
			return None, nil
		}
		if err := s.budget.AllocString(len(after)); err != nil {
			return nil, err
		}
		return StringValue(after), nil
	case "strip_suffix":
		before, found := strings.CutSuffix(text, operand)
		if !found {
			return None, nil
		}
		if err := s.budget.AllocString(len(before)); err != nil {
			return nil, err
		}
		return StringValue(before), nil
	case "split":
		return s.evalStringSplit(text, operand)
	default:
		return nil, fmt.Errorf("str has no method %q", method)
	}
}

func (s *evalState) evalStringSplit(text, separator string) (Value, error) {
	if separator == "" {
		return nil, errors.New("str.split separator must not be empty")
	}
	if err := s.budget.ChargeScanBytes(len(text)); err != nil {
		return nil, err
	}
	count := 1
	for remaining := text; ; {
		position := strings.Index(remaining, separator)
		if position < 0 {
			break
		}
		count++
		if err := s.budget.checkCollectionLen(count); err != nil {
			return nil, err
		}
		remaining = remaining[position+len(separator):]
	}
	if err := s.budget.AllocList(count); err != nil {
		return nil, err
	}
	parts := strings.SplitN(text, separator, count)
	elements := make([]Value, len(parts))
	for i, part := range parts {
		elements[i] = StringValue(part)
	}
	return &ListValue{elements: elements}, nil
}
