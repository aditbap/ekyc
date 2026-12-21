//! Prometheus HTTP request counter and latency middleware.

use axum::body::Body;
use axum::extract::MatchedPath;
use axum::http::Request;
use axum::middleware::Next;
use axum::response::Response;
use std::time::Instant;

/// Record low-cardinality HTTP request count and duration metrics using route templates.
pub async fn http_metrics_middleware(
    matched_path: Option<MatchedPath>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let method = req.method().as_str().to_owned();
    let path = matched_path.map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
    let start = Instant::now();

    let response = next.run(req).await;

    let elapsed = start.elapsed().as_secs_f64();
    let status = response.status().as_u16().to_string();
    metrics::counter!(
        "http_requests_total",
        "method" => method.clone(),
        "path" => path.clone(),
        "status" => status
    )
    .increment(1);
    metrics::histogram!(
        "http_request_duration_seconds",
        "method" => method,
        "path" => path
    )
    .record(elapsed);

    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::StatusCode;
    use axum::middleware::from_fn;
    use axum::routing::get;
    use metrics_exporter_prometheus::PrometheusBuilder;
    use tower::ServiceExt;

    #[tokio::test]
    async fn records_low_cardinality_route_template_metrics() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let app = Router::new()
            .route("/healthz", get(|| async { StatusCode::OK }))
            .route("/v1/sessions/{id}", get(|| async { StatusCode::OK }))
            .layer(from_fn(http_metrics_middleware));

        metrics::with_local_recorder(&recorder, || {
            let fut = async {
                let r1 = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/healthz")
                            .body(Body::empty())
                            .expect("healthz request"),
                    )
                    .await
                    .expect("healthz response");
                assert_eq!(r1.status(), StatusCode::OK);

                let r2 = app
                    .oneshot(
                        Request::builder()
                            .uri("/v1/sessions/ses_01ABCDEFGHJKMNPQRSTVWXYZ")
                            .body(Body::empty())
                            .expect("session request"),
                    )
                    .await
                    .expect("session response");
                assert_eq!(r2.status(), StatusCode::OK);
            };
            futures_poll_sync(fut);
        });

        let rendered = handle.render();
        assert!(
            rendered.contains("http_requests_total"),
            "missing http_requests_total in:\n{rendered}"
        );
        assert!(
            rendered.contains("path=\"/healthz\""),
            "missing /healthz label in:\n{rendered}"
        );
        assert!(
            rendered.contains("path=\"/v1/sessions/{id}\""),
            "expected low-cardinality route template label in:\n{rendered}"
        );
        assert!(
            !rendered.contains("ses_01ABCDEFGHJKMNPQRSTVWXYZ"),
            "raw session ID leaked into metric label:\n{rendered}"
        );
        assert!(
            rendered.contains("http_request_duration_seconds"),
            "missing http_request_duration_seconds in:\n{rendered}"
        );
    }

    fn futures_poll_sync<F: std::future::Future<Output = ()>>(fut: F) {
        use std::task::{Context, Poll, Waker};
        let mut fut = std::pin::pin!(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(()) => {}
            Poll::Pending => panic!("in-memory router test future unexpectedly yielded Pending"),
        }
    }
}
