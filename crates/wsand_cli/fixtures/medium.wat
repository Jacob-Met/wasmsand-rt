(module
  (memory 2 2)
  (data (i32.const 0) "wsand deterministic compute fixture")
  (func (param i32) (result i32)
    (i32.xor
      (i32.mul (local.get 0) (i32.const 16777619))
      (i32.const 31)))
  (func (export "_start")
    (local i32 i32)
    (local.set 1 (i32.load (i32.const 0)))
    (loop
      (local.set 1 (call 0 (local.get 1)))
      (i32.store
        (i32.add (i32.const 64) (i32.mul (local.get 0) (i32.const 4)))
        (local.get 1))
      (local.set 0 (i32.add (local.get 0) (i32.const 1)))
      (br_if 0 (i32.lt_u (local.get 0) (i32.const 256))))))
