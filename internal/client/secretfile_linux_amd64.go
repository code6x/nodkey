package client

// sysMemfdCreate is memfd_create(2), Linux 3.17. The syscall package of Go
// does not have it.
const sysMemfdCreate = 319
