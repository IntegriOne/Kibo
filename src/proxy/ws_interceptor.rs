//! Synchronous WebSocket frame interception contract from proxy.WsInterceptor.

use crate::core::web_socket_message::WebSocketMessage;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Forward,
    Edit(Vec<u8>),
    Drop,
}

pub trait WsInterceptor: Send + Sync {
    fn intercept(&self, frame: &WebSocketMessage) -> Decision;
}

#[derive(Default)]
pub struct ForwardAllWsInterceptor;

impl WsInterceptor for ForwardAllWsInterceptor {
    fn intercept(&self, _frame: &WebSocketMessage) -> Decision {
        Decision::Forward
    }
}
