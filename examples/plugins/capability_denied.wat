(module
  (import "sandbox" "fs_read" (func $fs_read (param i32 i32 i64) (result i32)))
  (import "sandbox" "net_egress" (func $net_egress (param i32 i32 i32 i64) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "/etc/passwd")
  (data (i32.const 64) "api.example.com")

  (func (export "_start")
    ;; This should be denied by fs path allowlist.
    i32.const 0
    i32.const 11
    i64.const 8
    call $fs_read
    drop

    ;; First egress call should be allowed (8 <= budget 16).
    i32.const 64
    i32.const 15
    i32.const 443
    i64.const 8
    call $net_egress
    drop

    ;; Second egress call should be denied by byte budget.
    i32.const 64
    i32.const 15
    i32.const 443
    i64.const 12
    call $net_egress
    drop
  )
)
