use super::{Desktop, Network, Notice};
use bydlo_runtime::{
    network::RequestLog,
    safety::SafetyPolicy,
    tg_ws::{TgWsProxy, domain_source},
};
use slint::ComponentHandle;
use std::{cell::RefCell, rc::Rc};
use tokio::{runtime::Runtime, sync::oneshot};

pub(super) struct Telegram {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    copy: Box<dyn Fn() -> bool>,
}

pub(super) fn telegram(
    ui: &Desktop,
    policy: SafetyPolicy,
    client: Option<Network>,
    log: RequestLog,
) -> Rc<RefCell<Option<Telegram>>> {
    let tool = Rc::new(RefCell::new(None::<Telegram>));
    let state = tool.clone();
    let weak = ui.as_weak();
    ui.on_copy_link(move || {
        if let Some(ui) = weak.upgrade() {
            ui.set_notice(if state.borrow().as_ref().is_some_and(|t| (t.copy)()) {
                Notice::LinkCopied
            } else {
                Notice::ReadFailed
            });
        }
    });
    let state = tool.clone();
    let weak = ui.as_weak();
    ui.on_telegram(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.set_notice(Notice::None);
        if ui.get_mock() {
            ui.set_tg(!ui.get_tg());
            return;
        }
        if ui.get_tool_busy() {
            return;
        }
        ui.set_tool_busy(true);
        let state = state.clone();
        let weak = weak.clone();
        let client = client.clone();
        let log = log.clone();
        if slint::spawn_local(async move {
            let current = state.borrow_mut().take();
            if let Some(t) = current {
                let _ = t.stop.send(());
                let result = t.task.await;
                if let Some(ui) = weak.upgrade() {
                    ui.set_tg(false);
                    ui.set_tool_busy(false);
                    if result.is_err() {
                        ui.set_notice(Notice::TelegramUnavailable);
                    }
                }
                return;
            }
            let result = tokio::spawn(async move {
                let proxy = TgWsProxy::bind(&policy, 0, TgWsProxy::generate_secret()?).await?;
                let proxy = match client {
                    Some(client) => proxy.with_domain_source(domain_source(client)),
                    None => proxy,
                };
                let link = proxy.link()?;
                Ok::<_, bydlo_runtime::tg_ws::Error>((proxy, link))
            })
            .await;
            let Some(ui) = weak.upgrade() else { return };
            ui.set_tool_busy(false);
            let Ok(Ok((proxy, link))) = result else {
                ui.set_notice(Notice::TelegramUnavailable);
                return;
            };
            let (stop, rx) = oneshot::channel();
            let task = tokio::spawn(async move {
                let _ = proxy
                    .serve(
                        async {
                            let _ = rx.await;
                        },
                        move |host| log.telegram(host),
                        |_| {},
                    )
                    .await;
            });
            *state.borrow_mut() = Some(Telegram {
                stop,
                task,
                copy: Box::new(move || {
                    arboard::Clipboard::new()
                        .and_then(|mut c| c.set_text(link.expose().to_string()))
                        .is_ok()
                }),
            });
            ui.set_tg(true);
        })
        .is_err()
        {
            ui.set_tool_busy(false);
            ui.set_notice(Notice::TelegramUnavailable);
        }
    });
    tool
}

/// Zapret runs in the helper. Returns the poll step for the UI timer.
pub(super) fn zapret(ui: &Desktop) -> Box<dyn Fn(&Desktop)> {
    use bydlo_runtime::zapret::Platform;
    let platform = if cfg!(windows) {
        Platform::Windows
    } else {
        Platform::Linux
    };
    let strategies = platform.strategies();
    let labels: Vec<slint::SharedString> = strategies.iter().map(|s| s.label().into()).collect();
    ui.set_zap_strategies(Rc::new(slint::VecModel::from(labels)).into());
    #[cfg(any(windows, target_os = "linux"))]
    let slot = Rc::new(RefCell::new(None::<bydlo_runtime::zapret::ZapretSession>));
    #[cfg(any(windows, target_os = "linux"))]
    let state = slot.clone();
    let weak = ui.as_weak();
    ui.on_zapret(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.set_notice(Notice::None);
        let mock = ui.get_mock();
        if mock {
            ui.set_zap(!ui.get_zap());
        }
        #[cfg(any(windows, target_os = "linux"))]
        if !mock {
            use bydlo_runtime::zapret::{GameFilter, Settings, ZapretSession};
            if ui.get_zap_busy() {
                return;
            }
            let picked = usize::try_from(ui.get_zap_strategy())
                .ok()
                .and_then(|i| strategies.get(i));
            let Some(&strategy) = picked.or(strategies.first()) else {
                return;
            };
            let settings = Settings {
                strategy,
                game_filter: match ui.get_zap_game() {
                    1 => GameFilter::Tcp,
                    2 => GameFilter::Udp,
                    3 => GameFilter::All,
                    _ => GameFilter::Off,
                },
                include: String::new(),
                exclude: String::new(),
            };
            ui.set_zap_busy(true);
            let state = state.clone();
            let weak = weak.clone();
            if slint::spawn_local(async move {
                let current = state.borrow_mut().take();
                let (running, ok) = match current {
                    Some(session) => {
                        let stopped = tokio::spawn(session.stop()).await;
                        (false, matches!(stopped, Ok(Ok(()))))
                    }
                    None => match tokio::spawn(ZapretSession::start(settings)).await {
                        Ok(Ok(session)) => {
                            *state.borrow_mut() = Some(session);
                            (true, true)
                        }
                        _ => (false, false),
                    },
                };
                let Some(ui) = weak.upgrade() else { return };
                ui.set_zap(running);
                ui.set_zap_busy(false);
                if !ok {
                    ui.set_notice(Notice::ZapretFailed);
                }
            })
            .is_err()
            {
                ui.set_zap_busy(false);
                ui.set_notice(Notice::ZapretFailed);
            }
        }
    });
    #[cfg(any(windows, target_os = "linux"))]
    return Box::new(move |ui: &Desktop| {
        if slot.borrow().as_ref().is_some_and(|s| s.is_finished()) {
            slot.borrow_mut().take();
            ui.set_zap(false);
            ui.set_notice(Notice::ZapretFailed);
        }
    });
    #[cfg(not(any(windows, target_os = "linux")))]
    Box::new(|_: &Desktop| {})
}

pub(super) fn poll(ui: &Desktop, telegram: &RefCell<Option<Telegram>>) {
    if telegram
        .borrow()
        .as_ref()
        .is_some_and(|t| t.task.is_finished())
    {
        telegram.borrow_mut().take();
        ui.set_tg(false);
        ui.set_notice(Notice::TelegramUnavailable);
    }
}

pub(super) fn stop(telegram: &RefCell<Option<Telegram>>, runtime: &Runtime) {
    if let Some(t) = telegram.borrow_mut().take() {
        let _ = t.stop.send(());
        let _ = runtime.block_on(t.task);
    }
}
