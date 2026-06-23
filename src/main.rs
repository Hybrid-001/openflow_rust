//! OpenFlow protocol library + SDN demo (controller + mock switch + REST API).

mod api;
mod controller;
mod flow_table;
mod oxm;
mod proto;
mod switch;

use clap::{Parser, Subcommand};
use std::sync::Arc;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::controller::{ControllerConfig, ControllerHandle, ControllerState};
use crate::proto::{OFP_VERSION_1_3, OFP_VERSION_1_5};
use crate::switch::{MockSwitch, SwitchConfig};

#[derive(Parser)]
#[command(
    name = "openflow",
    version,
    about = "OpenFlow 1.3/1.5 controller + mock switch + REST API"
)]
struct Cli {
    /// REST API port.
    #[arg(long, default_value = "18653", global = true)]
    api_port: u16,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run as OpenFlow controller (SDN server).
    Controller {
        #[arg(long, default_value = "6653")]
        listen_port: u16,
        #[arg(long, default_value = "0.0.0.0")]
        bind: String,
        /// OpenFlow version: 4 (1.3) or 6 (1.5).
        #[arg(long, default_value = "4")]
        openflow_version: u8,
    },
    /// Run as a mock OpenFlow switch.
    Switch {
        #[arg(long, default_value = "127.0.0.1")]
        controller_addr: String,
        #[arg(long, default_value = "6653")]
        controller_port: u16,
        #[arg(long, default_value = "1")]
        datapath_id: u64,
        #[arg(long, default_value = "4")]
        openflow_version: u8,
    },
    /// Run controller + switch + REST API in one process.
    Standalone {
        #[arg(long, default_value = "6653")]
        of_port: u16,
        #[arg(long, default_value = "127.0.0.1")]
        controller_addr: String,
        #[arg(long, default_value = "1")]
        datapath_id: u64,
        #[arg(long, default_value = "4")]
        openflow_version: u8,
    },
}

fn validate_version(v: u8) -> u8 {
    match v {
        4 => OFP_VERSION_1_3,
        6 => OFP_VERSION_1_5,
        _ => {
            eprintln!("unsupported openflow_version {v}, defaulting to 4 (1.3)");
            OFP_VERSION_1_3
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Controller {
            listen_port,
            bind,
            openflow_version,
        } => {
            run_controller_mode(bind, listen_port, validate_version(openflow_version), cli.api_port)
                .await;
        }
        Commands::Switch {
            controller_addr,
            controller_port,
            datapath_id,
            openflow_version,
        } => {
            run_switch_mode(
                controller_addr,
                controller_port,
                datapath_id,
                validate_version(openflow_version),
                cli.api_port,
            )
            .await;
        }
        Commands::Standalone {
            of_port,
            controller_addr,
            datapath_id,
            openflow_version,
        } => {
            run_standalone_mode(
                controller_addr,
                of_port,
                datapath_id,
                validate_version(openflow_version),
                cli.api_port,
            )
            .await;
        }
    }
}

async fn run_controller_mode(bind: String, of_port: u16, version: u8, api_port: u16) {
    let state = ControllerState::new();
    let handle = ControllerHandle::new(state.clone());
    let api_state = api::ApiState::new().with_controller(handle);

    let (ctrl_shutdown_tx, ctrl_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let (api_shutdown_tx, api_shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let api_handle = tokio::spawn(api::run_api(api_state, api_port, api_shutdown_rx));

    let cfg = ControllerConfig {
        listen_addr: bind,
        listen_port: of_port,
        openflow_version: version,
    };

    let ctrl_handle = tokio::spawn(async move {
        if let Err(e) = controller::run_controller(cfg, state, ctrl_shutdown_rx).await {
            error!("controller error: {e}");
        }
    });

    if tokio::signal::ctrl_c().await.is_ok() {
        info!("received Ctrl+C, shutting down");
    }
    let _ = ctrl_shutdown_tx.send(());
    let _ = api_shutdown_tx.send(());
    let _ = ctrl_handle.await;
    let _ = api_handle.await;
}

async fn run_switch_mode(
    controller_addr: String,
    controller_port: u16,
    datapath_id: u64,
    version: u8,
    api_port: u16,
) {
    let switch = MockSwitch::new(SwitchConfig {
        controller_addr,
        controller_port,
        datapath_id,
        openflow_version: version,
    });
    let api_state = api::ApiState::new().with_switch(switch.clone());

    let (sw_shutdown_tx, sw_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let (api_shutdown_tx, api_shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let api_handle = tokio::spawn(api::run_api(api_state, api_port, api_shutdown_rx));
    let sw_clone = switch.clone();
    let switch_handle = tokio::spawn(async move {
        if let Err(e) = sw_clone.run(sw_shutdown_rx).await {
            error!("switch error: {e}");
        }
    });

    if tokio::signal::ctrl_c().await.is_ok() {
        info!("received Ctrl+C, shutting down");
    }
    let _ = sw_shutdown_tx.send(());
    let _ = api_shutdown_tx.send(());
    let _ = switch_handle.await;
    let _ = api_handle.await;
}

async fn run_standalone_mode(
    controller_addr: String,
    of_port: u16,
    datapath_id: u64,
    version: u8,
    api_port: u16,
) {
    // Controller.
    let ctrl_state = ControllerState::new();
    let ctrl_handle_obj = ControllerHandle::new(ctrl_state.clone());

    // Switch.
    let switch = MockSwitch::new(SwitchConfig {
        controller_addr: controller_addr.clone(),
        controller_port: of_port,
        datapath_id,
        openflow_version: version,
    });

    let api_state = api::ApiState::new()
        .with_controller(ctrl_handle_obj)
        .with_switch(switch.clone());

    let (ctrl_shutdown_tx, ctrl_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let (sw_shutdown_tx, sw_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let (api_shutdown_tx, api_shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let api_handle = tokio::spawn(api::run_api(api_state, api_port, api_shutdown_rx));

    // Controller listener.
    let cfg = ControllerConfig {
        listen_addr: "0.0.0.0".to_string(),
        listen_port: of_port,
        openflow_version: version,
    };
    let ctrl_state_clone = ctrl_state.clone();
    let controller_join = tokio::spawn(async move {
        if let Err(e) = controller::run_controller(cfg, ctrl_state_clone, ctrl_shutdown_rx).await {
            error!("controller error: {e}");
        }
    });

    // Give the listener a moment to bind before the switch dials.
    tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;

    let sw_clone = switch.clone();
    let switch_join = tokio::spawn(async move {
        if let Err(e) = sw_clone.run(sw_shutdown_rx).await {
            error!("switch error: {e}");
        }
    });

    // Keep `Arc` import alive in case future modes need shared state.
    let _: Arc<()> = Arc::new(());

    if tokio::signal::ctrl_c().await.is_ok() {
        info!("received Ctrl+C, shutting down");
    }
    let _ = sw_shutdown_tx.send(());
    let _ = ctrl_shutdown_tx.send(());
    let _ = api_shutdown_tx.send(());
    let _ = switch_join.await;
    let _ = controller_join.await;
    let _ = api_handle.await;
}
