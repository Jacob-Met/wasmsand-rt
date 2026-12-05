(module
  ;; Fixed 1 MiB linear memory; active segments populate both ends at instantiation.
  (memory 16 16)
  (data (i32.const 0) "wsand first page")
  (data (i32.const 1048560) "wsand final page")
  (func (export "_start")
    (local i32)
    (loop
      (i32.store8 (local.get 0) (i32.const 73))
      (local.set 0 (i32.add (local.get 0) (i32.const 4096)))
      (br_if 0 (i32.lt_u (local.get 0) (i32.const 1048576))))))
