//! Sessions: what a call is decided against.
//!
//! A [`Session`] is one task (the trusted context `one_of_context` values,
//! `{task.*}` placeholders and `taskId` come from). `--task-context` makes
//! the gate's *implicit* session, which has no id.

use serde_json::Value;

/// One task a gate decides calls for.
#[derive(Clone, Default)]
pub struct Session {
    /// `None`: the implicit session.
    pub(crate) id: Option<String>,
    /// The trusted task context (never from the agent).
    pub(crate) task: Option<Value>,
}

impl std::fmt::Debug for Session {
    /// The task context's values are never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").field("id", &self.id).finish_non_exhaustive()
    }
}

impl Session {
    /// The explicit session `id` about `task`, an object with a non-empty
    /// string `taskId`: approvals and operation ids are bound to it.
    pub fn new(id: String, task: Value) -> Result<Self, String> {
        let session = Self { id: Some(id), task: Some(task) };
        match session.task_id() {
            Some(t) if !t.is_empty() => Ok(session),
            _ => Err("the task must be an object with a non-empty string taskId".into()),
        }
    }

    /// The session id; `None` for the implicit session.
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// The task context's `taskId`.
    pub fn task_id(&self) -> Option<&str> {
        self.task.as_ref()?.get("taskId")?.as_str()
    }
}
