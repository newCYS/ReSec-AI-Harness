//! Server-Sent Events (`/event` and `/global/event`) streaming endpoints.

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures::Stream;
use http::header::{CACHE_CONTROL, CONNECTION, CONTENT_TYPE};
use http::{HeaderValue, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;

use crate::events::ServerEvent;
use crate::routes::{AppState, ResponseBody};

struct ReceiverStream<T>(mpsc::Receiver<T>);

impl<T> Stream for ReceiverStream<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

fn format_event(event: &ServerEvent, global: bool, directory: &str) -> Bytes {
    let text = if global {
        event.to_global_sse_frame(directory)
    } else {
        event.to_sse_frame()
    };
    Bytes::from(text)
}

/// Start an SSE response stream for `/event` (`global = false`) or `/global/event` (`global = true`).
pub(crate) fn stream_events(state: &AppState, global: bool) -> Response<ResponseBody> {
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(256);
    let directory = state.config.cwd.to_string_lossy().to_string();
    let initial = format_event(
        &ServerEvent::new("server.connected", json!({})),
        global,
        &directory,
    );
    let _ = tx.try_send(Ok(Frame::data(initial)));

    let mut bus_rx = state.events.subscribe();
    let heartbeat_interval = state.config.heartbeat_interval;
    let shutdown = state.shutdown.clone();

    tokio::spawn(async move {
        let mut heartbeat = tokio::time::interval(heartbeat_interval);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Consume the immediate initial tick so the first heartbeat lands after `heartbeat_interval`.
        heartbeat.tick().await;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = heartbeat.tick() => {
                    let frame = format_event(
                        &ServerEvent::new("server.heartbeat", json!({})),
                        global,
                        &directory,
                    );
                    if tx.send(Ok(Frame::data(frame))).await.is_err() {
                        break;
                    }
                }
                received = bus_rx.recv() => {
                    match received {
                        Ok(event) => {
                            let frame = format_event(&event, global, &directory);
                            if tx.send(Ok(Frame::data(frame))).await.is_err() {
                                break;
                            }
                        }
                        Err(RecvError::Lagged(_)) => {
                            let frame = format_event(
                                &ServerEvent::new("server.heartbeat", json!({})),
                                global,
                                &directory,
                            );
                            if tx.send(Ok(Frame::data(frame))).await.is_err() {
                                break;
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let body = StreamBody::new(ReceiverStream(rx)).boxed();
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("keep-alive"));
    response
        .headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}
