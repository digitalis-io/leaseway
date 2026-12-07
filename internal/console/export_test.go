package console

// Acquire and Release expose the pool to the tests of the package.
func Acquire(i *Isolation) (uint32, error) { return i.acquire() }
func Release(i *Isolation, uid uint32)     { i.release(uid) }
