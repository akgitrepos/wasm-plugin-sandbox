(module
  (import "sandbox" "fs_read" (func $fs_read (param i32 i32 i64) (result i32)))
  (import "sandbox" "net_connect" (func $net_connect (param i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "/safe/data.txt")
  (data (i32.const 64) "api.example.com")

  (func (export "_start")
    i32.const 0
    i32.const 14
    i64.const 32
    call $fs_read
    i32.const 0
    i32.ne
    if
      unreachable
    end

    i32.const 64
    i32.const 15
    i32.const 443
    call $net_connect
    i32.const 0
    i32.ne
    if
      unreachable
    end
  )
)
