// Package emptylists makes sure that a list with nothing in it is written to
// JSON as [], never as null.
package emptylists

import "reflect"

// Fill makes every nil list in what pointer points to an empty one. Go writes
// a nil list as null, but in Clavesight's JSON null means only that a value is
// not known: a list with nothing in it is a known thing.
//
// It goes through structs, pointers, lists and maps of pointers. Byte slices
// (which are written as text) and anything unexported are left alone.
func Fill(pointer any) { fill(reflect.ValueOf(pointer)) }

func fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			fill(v.Elem())
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				fill(v.Field(i))
			}
		}
	case reflect.Map:
		if v.Type().Elem().Kind() == reflect.Pointer {
			for _, key := range v.MapKeys() {
				fill(v.MapIndex(key))
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		if v.IsNil() {
			if v.CanSet() {
				v.Set(reflect.MakeSlice(v.Type(), 0, 0))
			}
			return
		}
		for i := 0; i < v.Len(); i++ {
			fill(v.Index(i))
		}
	}
}
