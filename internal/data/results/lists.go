package results

import "reflect"

// fillLists makes every list in a report that has nothing in it an empty list
// instead of a nil one. Go writes a nil list as null, but format 3 writes
// null only for a value that is not known: a list with nothing in it is a
// known thing, and is written as [].
//
// It goes through the report's structs, pointers and lists. Byte slices (which
// are written as text), maps and anything unexported are left alone.
func fillLists(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			fillLists(v.Elem())
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				fillLists(v.Field(i))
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
			fillLists(v.Index(i))
		}
	}
}
