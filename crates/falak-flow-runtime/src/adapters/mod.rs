//! Storage, Core command and Office Compute adapters for Falak Flow.

pub mod core;
pub mod office;

#[cfg(feature = "postgres")]
pub mod postgres;

#[cfg(feature = "sqlite")]
pub mod sqlite;

pub use core::CoreCommandOperation;
pub use office::{OfficeComputeBridge, OfficeJobOperation};

#[cfg(feature = "postgres")]
pub use postgres::PostgresFlowStore;

#[cfg(feature = "sqlite")]
pub use sqlite::SqliteFlowStore;
