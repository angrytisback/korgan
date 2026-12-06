//! RED metrics (rate, errors, duration) for every HTTP request.
//!
//! The business counters (`korgan_auth_attempts_total`, …) say *what* happened; these say *how the
//! service is behaving*: request rate and status mix per route, and a latency histogram for
//! alerting on p95/p99. The middleware is the outermost layer, so shed (`503`), rate-limited
//! (`429`) and timed-out (`408`) requests are counted too.
//!
//! Label cardinality is bounded by construction: `route` is the matched route *template*
//! (`/api/v1/auth/oauth/{provider}/url`, never the concrete path), requests that match nothing
//! share `unmatched`, and unknown HTTP methods collapse into `OTHER`.

use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;
use http::Method;

use super::HEALTH_METRICS_EXEMPT_PATHS;
use crate::telemetry::{REQUEST_DURATION_SECONDS, REQUESTS_TOTAL};

/// Records the count and duration of the request once the response is produced.
pub async fn http_metrics_middleware(request: Request, next: Next) -> Response {
    // Probes and scrapes would dominate the series and say nothing about users.
    if HEALTH_METRICS_EXEMPT_PATHS.contains(&request.uri().path()) {
        return next.run(request).await;
    }

    let method = method_label(request.method());
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .cloned()
        .map_or_else(|| "unmatched".to_owned(), |path| path.as_str().to_owned());

    let started = Instant::now();
    let response = next.run(request).await;
    let elapsed = started.elapsed().as_secs_f64();

    metrics::counter!(
        REQUESTS_TOTAL,
        "method" => method,
        "route" => route.clone(),
        "status" => response.status().as_str().to_owned()
    )
    .increment(1);
    metrics::histogram!(
        REQUEST_DURATION_SECONDS,
        "method" => method,
        "route" => route
    )
    .record(elapsed);

    response
}

/// Standard methods keep their name; anything else is `OTHER` so a client cannot mint labels.
fn method_label(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        _ => "OTHER",
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::middleware::from_fn;
    use axum::routing::get;
    use metrics_exporter_prometheus::PrometheusBuilder;
    use tower::ServiceExt;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn get_request(path: &str) -> Result<Request<Body>, http::Error> {
        Request::builder().uri(path).body(Body::empty())
    }

    /// Drives requests through the middleware on a throw-away recorder and returns the scrape.
    fn scrape_after(paths: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        metrics::with_local_recorder(&recorder, || -> TestResult {
            runtime.block_on(async {
                let app = Router::new()
                    .route("/items/{id}", get(|| async { "ok" }))
                    .route("/health", get(|| async { "up" }))
                    .layer(from_fn(http_metrics_middleware));
                for path in paths {
                    app.clone().oneshot(get_request(path)?).await?;
                }
                Ok(())
            })
        })?;
        Ok(handle.render())
    }

    #[test]
    fn counts_by_route_template_not_by_concrete_path() -> TestResult {
        let scrape = scrape_after(&["/items/1", "/items/2", "/items/3"])?;
        assert!(
            scrape.contains(
                "korgan_http_requests_total{method=\"GET\",route=\"/items/{id}\",status=\"200\"} 3"
            ),
            "{scrape}"
        );
        assert!(!scrape.contains("/items/1"), "{scrape}");
        Ok(())
    }

    #[test]
    fn unmatched_paths_share_one_series_and_probes_are_skipped() -> TestResult {
        let scrape = scrape_after(&["/nope/a", "/nope/b", "/health"])?;
        assert!(
            scrape.contains(
                "korgan_http_requests_total{method=\"GET\",route=\"unmatched\",status=\"404\"} 2"
            ),
            "{scrape}"
        );
        assert!(!scrape.contains("route=\"/health\""), "{scrape}");
        Ok(())
    }

    #[test]
    fn unknown_methods_collapse_into_other() {
        assert_eq!(method_label(&Method::GET), "GET");
        let custom = Method::from_bytes(b"BREW").unwrap_or(Method::GET);
        assert_eq!(method_label(&custom), "OTHER");
    }
}
