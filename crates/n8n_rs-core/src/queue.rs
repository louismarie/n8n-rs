use crate::engine::{
    execute_workflow_capturing_failure, execute_workflow_from_node_capturing_failure,
    ExecutionOptions,
};
use crate::error::EngineError;
use crate::storage::{ExecutionLogRecord, Storage};
use crate::workflow::Workflow;
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Configuration for the bounded worker-pool [`ExecutionQueue`].
#[derive(Debug, Clone)]
pub struct QueueConfig {
    pub max_concurrency: usize,
    pub max_queue_depth: usize,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            max_concurrency: 4,
            max_queue_depth: 4_096,
        }
    }
}

struct QueueJob {
    execution_id: String,
    workflow_id: String,
    input_items: Vec<Value>,
    options: ExecutionOptions,
    resume_from_node: Option<String>,
    prior_node_outputs: BTreeMap<String, Vec<Vec<Value>>>,
}

struct QueueShared {
    storage: Arc<Mutex<Storage>>,
    workflows: Mutex<BTreeMap<String, Workflow>>,
    pending: Mutex<VecDeque<QueueJob>>,
    job_available: Condvar,
    completion_cv: Condvar,
    completion_mu: Mutex<()>,
    shutdown: AtomicBool,
    max_queue_depth: usize,
    active_workers: AtomicUsize,
    peak_concurrency: AtomicUsize,
}

/// Bounded worker-pool execution queue with persistent SQLite status transitions
/// (`queued` -> `running` -> `success` | `error` | `canceled` | `waiting`)
/// and retry strictly from the failed node.
pub struct ExecutionQueue {
    shared: Arc<QueueShared>,
    workers: Vec<thread::JoinHandle<()>>,
}

impl ExecutionQueue {
    /// Starts a bounded worker pool sharing `storage` and the initial `workflows` registry.
    pub fn start(
        storage: Arc<Mutex<Storage>>,
        workflows: BTreeMap<String, Workflow>,
        config: QueueConfig,
    ) -> Result<Self, EngineError> {
        let concurrency = config.max_concurrency.clamp(1, 64);
        let max_queue_depth = config.max_queue_depth.max(1);

        {
            let guard = storage
                .lock()
                .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
            for wf in workflows.values() {
                let _ = guard.upsert_workflow(wf)?;
            }
        }

        let shared = Arc::new(QueueShared {
            storage,
            workflows: Mutex::new(workflows),
            pending: Mutex::new(VecDeque::new()),
            job_available: Condvar::new(),
            completion_cv: Condvar::new(),
            completion_mu: Mutex::new(()),
            shutdown: AtomicBool::new(false),
            max_queue_depth,
            active_workers: AtomicUsize::new(0),
            peak_concurrency: AtomicUsize::new(0),
        });

        let mut workers = Vec::with_capacity(concurrency);
        for _ in 0..concurrency {
            let s = Arc::clone(&shared);
            let handle = thread::spawn(move || worker_loop(s));
            workers.push(handle);
        }

        Ok(Self { shared, workers })
    }

    /// Registers or replaces a workflow definition in both memory and SQLite.
    pub fn register_workflow(&self, wf: Workflow) -> Result<String, EngineError> {
        let wf_id = {
            let guard = self
                .shared
                .storage
                .lock()
                .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
            guard.upsert_workflow(&wf)?
        };
        let mut wf_guard = self
            .shared
            .workflows
            .lock()
            .map_err(|_| EngineError::Server("workflow registry lock poisoned".into()))?;
        wf_guard.insert(wf_id.clone(), wf);
        Ok(wf_id)
    }

    /// Enqueues a workflow execution, immediately persisting `status = 'queued'` in SQLite.
    pub fn enqueue(
        &self,
        workflow_id: &str,
        trigger_type: &str,
        input_items: Vec<Value>,
        options: ExecutionOptions,
    ) -> Result<String, EngineError> {
        let wf_name = {
            let wf_guard = self
                .shared
                .workflows
                .lock()
                .map_err(|_| EngineError::Server("workflow registry lock poisoned".into()))?;
            let wf = wf_guard.get(workflow_id).ok_or_else(|| {
                EngineError::InvalidWorkflow(format!("workflow '{workflow_id}' not registered"))
            })?;
            wf.name.clone()
        };

        let mut pending_guard = self
            .shared
            .pending
            .lock()
            .map_err(|_| EngineError::Server("queue pending lock poisoned".into()))?;
        if pending_guard.len() >= self.shared.max_queue_depth {
            return Err(EngineError::Server(format!(
                "execution queue full (max_queue_depth={})",
                self.shared.max_queue_depth
            )));
        }

        let exec_id = {
            let storage_guard = self
                .shared
                .storage
                .lock()
                .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
            storage_guard.enqueue_execution(
                workflow_id,
                &wf_name,
                trigger_type,
                &input_items,
                None,
            )?
        };

        let mut job_opts = options;
        if job_opts.execution_id.is_none() {
            job_opts.execution_id = Some(exec_id.clone());
        }

        pending_guard.push_back(QueueJob {
            execution_id: exec_id.clone(),
            workflow_id: workflow_id.to_string(),
            input_items,
            options: job_opts,
            resume_from_node: None,
            prior_node_outputs: BTreeMap::new(),
        });
        drop(pending_guard);
        self.shared.job_available.notify_one();
        Ok(exec_id)
    }

    /// Cancels a `queued` or `waiting` execution atomically in SQLite and removes it from
    /// the pending worker queue if not yet started.
    pub fn cancel(&self, execution_id: &str) -> Result<bool, EngineError> {
        let canceled = {
            let storage_guard = self
                .shared
                .storage
                .lock()
                .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
            storage_guard.cancel_execution(execution_id)?
        };
        if canceled {
            if let Ok(mut pending_guard) = self.shared.pending.lock() {
                pending_guard.retain(|j| j.execution_id != execution_id);
            }
            if let Ok(_g) = self.shared.completion_mu.lock() {
                self.shared.completion_cv.notify_all();
            }
        }
        Ok(canceled)
    }

    /// Retries a failed execution strictly starting from its persisted `failed_node`,
    /// reusing upstream `node_outputs` without re-executing already-succeeded upstream nodes.
    pub fn retry(
        &self,
        failed_execution_id: &str,
        options_override: Option<ExecutionOptions>,
    ) -> Result<String, EngineError> {
        let prior = self.get_execution(failed_execution_id)?.ok_or_else(|| {
            EngineError::Storage(format!("execution '{failed_execution_id}' not found"))
        })?;

        if prior.status != "error" {
            return Err(EngineError::InvalidWorkflow(format!(
                "cannot retry execution '{failed_execution_id}' with status '{}' (expected 'error')",
                prior.status
            )));
        }

        let failed_node = prior.failed_node.clone();
        let prior_outputs: BTreeMap<String, Vec<Vec<Value>>> =
            serde_json::from_value(prior.node_outputs.clone()).unwrap_or_default();
        let input_items: Vec<Value> = match prior.input_items {
            Value::Array(arr) => arr,
            Value::Null => Vec::new(),
            other => vec![other],
        };

        let mut pending_guard = self
            .shared
            .pending
            .lock()
            .map_err(|_| EngineError::Server("queue pending lock poisoned".into()))?;
        if pending_guard.len() >= self.shared.max_queue_depth {
            return Err(EngineError::Server(format!(
                "execution queue full (max_queue_depth={})",
                self.shared.max_queue_depth
            )));
        }

        let retry_exec_id = {
            let storage_guard = self
                .shared
                .storage
                .lock()
                .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
            storage_guard.enqueue_execution(
                &prior.workflow_id,
                &prior.workflow_name,
                "retry",
                &input_items,
                Some(failed_execution_id),
            )?
        };

        let mut opts = options_override.unwrap_or_default();
        opts.execution_id = Some(retry_exec_id.clone());
        opts.execution_mode = "retry".to_string();

        pending_guard.push_back(QueueJob {
            execution_id: retry_exec_id.clone(),
            workflow_id: prior.workflow_id,
            input_items,
            options: opts,
            resume_from_node: failed_node,
            prior_node_outputs: prior_outputs,
        });
        drop(pending_guard);
        self.shared.job_available.notify_one();
        Ok(retry_exec_id)
    }

    /// Reads the latest persisted SQLite record for an execution ID.
    pub fn get_execution(
        &self,
        execution_id: &str,
    ) -> Result<Option<ExecutionLogRecord>, EngineError> {
        let storage_guard = self
            .shared
            .storage
            .lock()
            .map_err(|_| EngineError::Storage("storage lock poisoned".into()))?;
        storage_guard.get_execution(execution_id)
    }

    /// Blocks until the execution reaches a terminal status (`success`, `error`, `canceled`,
    /// or `waiting`) or `timeout` expires.
    pub fn wait_for_execution(
        &self,
        execution_id: &str,
        timeout: Duration,
    ) -> Result<ExecutionLogRecord, EngineError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(rec) = self.get_execution(execution_id)? {
                if matches!(
                    rec.status.as_str(),
                    "success" | "error" | "canceled" | "waiting"
                ) {
                    return Ok(rec);
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(EngineError::Server(format!(
                    "timed out waiting for execution '{execution_id}'"
                )));
            }
            let remaining = (deadline - now).min(Duration::from_millis(50));
            if let Ok(guard) = self.shared.completion_mu.lock() {
                let _ = self.shared.completion_cv.wait_timeout(guard, remaining);
            }
        }
    }

    /// Returns the currently active worker count.
    pub fn active_workers(&self) -> usize {
        self.shared.active_workers.load(Ordering::SeqCst)
    }

    /// Returns the peak observed concurrent worker count across this queue's lifetime.
    pub fn peak_concurrency(&self) -> usize {
        self.shared.peak_concurrency.load(Ordering::SeqCst)
    }

    /// Gracefully stops all worker threads.
    pub fn shutdown(mut self) {
        self.stop_workers();
    }

    fn stop_workers(&mut self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        self.shared.job_available.notify_all();
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for ExecutionQueue {
    fn drop(&mut self) {
        self.stop_workers();
    }
}

fn worker_loop(shared: Arc<QueueShared>) {
    loop {
        let job = {
            let Ok(mut pending) = shared.pending.lock() else {
                break;
            };
            while pending.is_empty() && !shared.shutdown.load(Ordering::SeqCst) {
                let Ok(next_guard) = shared.job_available.wait(pending) else {
                    return;
                };
                pending = next_guard;
            }
            if shared.shutdown.load(Ordering::SeqCst) && pending.is_empty() {
                break;
            }
            pending.pop_front()
        };

        let Some(job) = job else {
            continue;
        };

        // Atomically transition `queued` -> `running` in SQLite; skip if canceled
        let transitioned = match shared.storage.lock() {
            Ok(guard) => guard
                .transition_execution_running(&job.execution_id)
                .unwrap_or(false),
            Err(_) => false,
        };
        if !transitioned {
            if let Ok(_g) = shared.completion_mu.lock() {
                shared.completion_cv.notify_all();
            }
            continue;
        }

        let current_active = shared.active_workers.fetch_add(1, Ordering::SeqCst) + 1;
        shared
            .peak_concurrency
            .fetch_max(current_active, Ordering::SeqCst);

        let wf_opt = shared
            .workflows
            .lock()
            .ok()
            .and_then(|map| map.get(&job.workflow_id).cloned());

        let t0 = Instant::now();
        match wf_opt {
            Some(wf) => {
                let exec_res = if let Some(ref start_node) = job.resume_from_node {
                    execute_workflow_from_node_capturing_failure(
                        &wf,
                        start_node,
                        job.prior_node_outputs,
                        job.input_items,
                        &job.options,
                    )
                } else {
                    execute_workflow_capturing_failure(&wf, job.input_items, &job.options)
                };
                let duration_us = t0.elapsed().as_micros() as u64;
                if let Ok(guard) = shared.storage.lock() {
                    match exec_res {
                        Ok(res) => {
                            let _ = guard.complete_execution_success(
                                &job.execution_id,
                                duration_us,
                                &res,
                                &job.options.credentials,
                            );
                        }
                        Err(snap) => {
                            let err_msg = snap.error.to_string();
                            let _ = guard.complete_execution_error(
                                &job.execution_id,
                                duration_us,
                                &snap.partial_outputs,
                                &snap.trace,
                                &snap.errors,
                                snap.failed_node.as_deref(),
                                &err_msg,
                                &job.options.credentials,
                            );
                        }
                    }
                }
            }
            None => {
                let duration_us = t0.elapsed().as_micros() as u64;
                if let Ok(guard) = shared.storage.lock() {
                    let _ = guard.complete_execution_error(
                        &job.execution_id,
                        duration_us,
                        &BTreeMap::new(),
                        &[],
                        &[],
                        None,
                        &format!("workflow '{}' missing from registry", job.workflow_id),
                        &job.options.credentials,
                    );
                }
            }
        }

        shared.active_workers.fetch_sub(1, Ordering::SeqCst);
        if let Ok(_g) = shared.completion_mu.lock() {
            shared.completion_cv.notify_all();
        }
    }
}
