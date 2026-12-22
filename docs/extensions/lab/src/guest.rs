use anyhow::{Result, ensure};
use wasmi::{Config, Engine, ExternType, Linker, Module, Store, StoreLimitsBuilder, ValType::I32};
use wasmparser::{Parser, Payload};

#[derive(Clone)]
pub struct Guest(Module);

impl Guest {
    // Inspect the contract without instantiating or invoking the guest.
    pub fn validate(wasm: &[u8]) -> Result<Self> {
        for item in Parser::new(0).parse_all(wasm) {
            ensure!(
                !matches!(item?, Payload::StartSection { .. }),
                "start function forbidden"
            );
        }
        let mut cfg = Config::default();
        cfg.consume_fuel(true);
        let module = Module::new(&Engine::new(&cfg), wasm)?;
        ensure!(module.imports().next().is_none(), "imports forbidden");
        for (name, params) in [("kibo_init", &[][..]), ("kibo_update", &[I32, I32][..])] {
            ensure!(
                matches!(module.get_export(name), Some(ExternType::Func(f))
                if f.params() == params && f.results() == [I32]),
                "wrong ABI for {name}"
            );
        }
        Ok(Self(module))
    }

    // Transient instance per event. Only the host keeps the returned value.
    pub fn call(&self, event: Option<u8>, value: i32) -> Result<i32> {
        let engine = self.0.engine();
        let limits = StoreLimitsBuilder::new()
            .memories(1)
            .memory_size(2 * 1024 * 1024)
            .tables(1)
            .table_elements(256)
            .build();
        let mut store = Store::new(engine, limits);
        store.limiter(|limits| limits);
        store.set_fuel(100_000)?;
        let instance = Linker::new(engine).instantiate_and_start(&mut store, &self.0)?;
        let result = match event {
            None => instance
                .get_typed_func::<(), i32>(&store, "kibo_init")?
                .call(&mut store, ())?,
            Some(id) => instance
                .get_typed_func::<(i32, i32), i32>(&store, "kibo_update")?
                .call(&mut store, (i32::from(id), value))?,
        };
        ensure!(
            (0..=999_999).contains(&result),
            "guest returned an invalid value"
        );
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(prefix: &str, init: &str, update: &str) -> Vec<u8> {
        wat::parse_str(format!(
            r#"(module {prefix}
            (func (export "kibo_init") (result i32) {init})
            (func (export "kibo_update") (param i32 i32) (result i32) {update}))"#
        ))
        .unwrap()
    }

    #[test]
    fn no_imports_start_or_wrong_signature() {
        for prefix in [
            r#"(import "env" "log" (func))"#,
            "(func $boot) (start $boot)",
        ] {
            assert!(Guest::validate(&module(prefix, "i32.const 0", "local.get 1")).is_err());
        }
        let bad = wat::parse_str(
            r#"(module
            (func (export "kibo_init") (result i32) i32.const 0)
            (func (export "kibo_update") (param i64) (result i32) i32.const 0))"#,
        )
        .unwrap();
        assert!(Guest::validate(&bad).is_err());
    }

    #[test]
    fn rejects_invalid_results_and_stops_runaway_events() {
        let guest =
            Guest::validate(&module("", "i32.const -1", "(loop br 0) unreachable")).unwrap();
        assert!(guest.call(None, 0).is_err());
        let err = guest.call(Some(1), 0).unwrap_err();
        assert!(err.to_string().contains("fuel"), "{err}");
    }
}
