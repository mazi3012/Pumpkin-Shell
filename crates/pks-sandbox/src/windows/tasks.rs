//! Scheduled-task cleanup at session end (PRD FR-DET `WIN-PERSIST`, Phase 16b step 16.6).
//!
//! A scheduled task can run a program as the sandbox account at a later time, outside
//! any session. The service runs as SYSTEM, and it reads the Task Scheduler service
//! through COM. It walks every folder and deletes each task whose principal is the
//! sandbox account. A task is matched by the SID its principal resolves to, not by its
//! name, so a task for another account is never removed.

use ::windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use ::windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use ::windows::Win32::System::TaskScheduler::{
    IRegisteredTask, ITaskFolder, ITaskService, TASK_ENUM_HIDDEN, TaskScheduler,
};
use ::windows::Win32::System::Variant::VARIANT;
use ::windows::core::BSTR;

use super::account::{self, AccountError};

/// Why the scheduled tasks could not all be checked or removed.
#[derive(Debug, thiserror::Error)]
pub enum TaskError {
    /// A COM or Task Scheduler call failed.
    #[error("{context} failed: {message}")]
    Com {
        context: &'static str,
        message: String,
    },
    /// A task's principal could not be resolved to an account. The cleanup cannot tell
    /// whose task it is, so it stops.
    #[error("the principal of task {task} cannot be resolved: {source}")]
    Principal {
        task: String,
        #[source]
        source: AccountError,
    },
}

/// Removes every scheduled task whose principal is the account `account_sid` (binary
/// SID). Returns how many tasks were removed.
///
/// # Errors
/// Fails when the Task Scheduler service cannot be reached, a task cannot be read or
/// removed, or a task's principal cannot be resolved. Tasks removed before the failure
/// stay removed.
pub fn remove_account_tasks(account_sid: &[u8]) -> Result<usize, TaskError> {
    remove_account_tasks_report(account_sid).map(|removed| removed.len())
}

/// Like `remove_account_tasks`, and returns a label for each task removed, such as
/// `scheduled task pks-task`.
///
/// # Errors
/// The same as `remove_account_tasks`.
pub fn remove_account_tasks_report(account_sid: &[u8]) -> Result<Vec<String>, TaskError> {
    let _com = ComGuard::new()?;
    let root = connect_root()?;
    walk(&root, account_sid)
}

/// Connects to the Task Scheduler service and returns its root folder. COM must be
/// initialized on this thread.
pub fn connect_root() -> Result<ITaskFolder, TaskError> {
    // SAFETY: the class and interface are the Task Scheduler's own; the service object is
    // released when the returned reference drops.
    let service: ITaskService =
        unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| com("CoCreateInstance(TaskScheduler)", &e))?;
    let empty = VARIANT::default();
    // SAFETY: an empty VARIANT for each argument means the local machine and the caller.
    unsafe { service.Connect(&empty, &empty, &empty, &empty) }
        .map_err(|e| com("ITaskService::Connect", &e))?;
    // SAFETY: the root folder path is a constant string.
    unsafe { service.GetFolder(&BSTR::from("\\")) }.map_err(|e| com("ITaskService::GetFolder", &e))
}

/// Removes the tasks of `folder` and of its subfolders that belong to the account.
fn walk(folder: &ITaskFolder, account_sid: &[u8]) -> Result<Vec<String>, TaskError> {
    let names = owned_task_names(folder, account_sid)?;
    let mut removed = Vec::new();
    for name in &names {
        // SAFETY: `name` is a task name read from this folder; flags 0 is the default.
        unsafe { folder.DeleteTask(name, 0) }.map_err(|e| com("ITaskFolder::DeleteTask", &e))?;
        removed.push(format!("scheduled task {}", String::from_utf16_lossy(name)));
    }
    // SAFETY: flags 0 asks for the direct subfolders.
    let subfolders =
        unsafe { folder.GetFolders(0) }.map_err(|e| com("ITaskFolder::GetFolders", &e))?;
    // SAFETY: a collection of folders; the count is read first.
    let count =
        unsafe { subfolders.Count() }.map_err(|e| com("ITaskFolderCollection::Count", &e))?;
    for index in 1..=count {
        // SAFETY: `index` is within the count, and collection indexes start at 1.
        let sub = unsafe { subfolders.get_Item(&VARIANT::from(index)) }
            .map_err(|e| com("ITaskFolderCollection::get_Item", &e))?;
        removed.extend(walk(&sub, account_sid)?);
    }
    Ok(removed)
}

/// The names of the tasks in `folder` whose principal is the account.
fn owned_task_names(folder: &ITaskFolder, account_sid: &[u8]) -> Result<Vec<BSTR>, TaskError> {
    // SAFETY: TASK_ENUM_HIDDEN asks for hidden tasks too, so none is left behind.
    let tasks = unsafe { folder.GetTasks(TASK_ENUM_HIDDEN.0) }
        .map_err(|e| com("ITaskFolder::GetTasks", &e))?;
    // SAFETY: a collection of tasks; the count is read first.
    let count =
        unsafe { tasks.Count() }.map_err(|e| com("IRegisteredTaskCollection::Count", &e))?;
    let mut names = Vec::new();
    for index in 1..=count {
        // SAFETY: `index` is within the count, and collection indexes start at 1.
        let task = unsafe { tasks.get_Item(&VARIANT::from(index)) }
            .map_err(|e| com("IRegisteredTaskCollection::get_Item", &e))?;
        let user = principal_user(&task)?;
        if user.trim().is_empty() {
            continue;
        }
        let owner = account::lookup_account_sid(&user).map_err(|source| TaskError::Principal {
            task: user.clone(),
            source,
        })?;
        if owner.as_deref() == Some(account_sid) {
            // SAFETY: reads the name of a task from this folder.
            let name = unsafe { task.Name() }.map_err(|e| com("IRegisteredTask::Name", &e))?;
            names.push(name);
        }
    }
    Ok(names)
}

/// The account name in a task's principal. An empty name means the task has none.
fn principal_user(task: &IRegisteredTask) -> Result<String, TaskError> {
    // SAFETY: reads the definition of a registered task.
    let definition =
        unsafe { task.Definition() }.map_err(|e| com("IRegisteredTask::Definition", &e))?;
    // SAFETY: reads the principal of a task definition.
    let principal =
        unsafe { definition.Principal() }.map_err(|e| com("ITaskDefinition::Principal", &e))?;
    let mut user = BSTR::default();
    // SAFETY: `user` receives a BSTR that the BSTR wrapper frees.
    unsafe { principal.UserId(&mut user) }.map_err(|e| com("IPrincipal::UserId", &e))?;
    Ok(String::from_utf16_lossy(&user))
}

fn com(context: &'static str, error: &::windows::core::Error) -> TaskError {
    TaskError::Com {
        context,
        message: error.to_string(),
    }
}

/// Initializes COM for this thread and uninitializes it on drop, when this call
/// initialized it. A thread that already uses another COM mode is left as it is.
pub struct ComGuard {
    initialized: bool,
}

impl ComGuard {
    /// Initializes COM as multithreaded.
    ///
    /// # Errors
    /// Fails when COM cannot be initialized.
    pub fn new() -> Result<Self, TaskError> {
        // SAFETY: no reserved argument. Each successful call is undone by the drop.
        let status = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if status.is_ok() {
            Ok(Self { initialized: true })
        } else if status == RPC_E_CHANGED_MODE {
            Ok(Self { initialized: false })
        } else {
            Err(TaskError::Com {
                context: "CoInitializeEx",
                message: format!("HRESULT 0x{:08X}", status.0),
            })
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: balances the successful CoInitializeEx in `new`.
            unsafe { CoUninitialize() };
        }
    }
}
