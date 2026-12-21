//go:build tinygo.wasm && wasm_unknown

package main

import "unsafe"

// wasm-unknown lacks TinyGo's wasip2 canonical ABI allocation export. This
// mirrors the pinned TinyGo runtime's cabi_realloc and operates only on guest
// linear memory. The build pins the compiler because this symbol is internal.
//
//go:linkname runtimeRealloc runtime.realloc
func runtimeRealloc(ptr unsafe.Pointer, size uintptr) unsafe.Pointer

//export cabi_realloc
func cabiRealloc(ptr, oldSize, align, newSize unsafe.Pointer) unsafe.Pointer {
	return runtimeRealloc(ptr, uintptr(newSize))
}
