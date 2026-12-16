use super::PublishedPageMeta;

const SITE_CSS: &str = include_str!("../../web/site.css");
const MANAGEMENT_CSS: &str = include_str!("../../web/management.css");
const REPORT_CSS: &str = include_str!("../../web/report.css");
const PIXEL_SCRIPT: &str = include_str!("../../web/pixel-display.js");
const REPORT_SCRIPT: &str = include_str!("../../web/report.js");

pub fn render_index_html(meta: &PublishedPageMeta) -> String {
    let title = escape_html(&meta.title);
    let description = escape_html(
        meta.description
            .as_deref()
            .unwrap_or("Published domain scan"),
    );
    let scan_time = escape_html(&meta.scan_finished_at);
    let result_count = meta.result_count;
    let slug = escape_html(&meta.slug);

    format!(
        r##"<!DOCTYPE html>
<html lang="en" data-motion="off">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#F3ACF0">
    <meta name="description" content="{description}">
    <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 9 9' shape-rendering='crispEdges'%3E%3Cpath fill='%23F3ACF0' d='M0 0h9v9H0z'/%3E%3Cpath fill='%230A0A0A' d='M1 1h5v1h1v1h1v3H7v1H6v1H1zm2 2v3h3V3z' fill-rule='evenodd'/%3E%3C/svg%3E">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter+Tight:wght@400;500;600;700;800;900&amp;family=Noto+Sans+SC:wght@400;500;600;700;800;900&amp;display=swap">
    <title>{title} — Domain Scanner</title>
    <style>
{SITE_CSS}
{MANAGEMENT_CSS}
{REPORT_CSS}
    </style>
</head>
<body class="subpage report-page" data-release-slug="{slug}">
    <a class="skip-link button" href="#results">Skip to candidates</a>
    <header class="site-header" data-surface="sodium">
        <div class="wrap swiss header-grid">
            <a class="brand" href="../../index.html" aria-label="Domain Scanner home">
                <span class="brand-mark"><svg data-bitmap="D" aria-hidden="true" viewBox="0 0 7 9" shape-rendering="crispEdges"><path fill="currentColor" d="M0 0h5v9H0zm5 1h1v7H5zm1 2h1v3H6zM2 2v5h2V2z" fill-rule="evenodd"/></svg></span>
                <span>DOMAIN<br>SCANNER</span>
            </a>
            <nav class="site-nav" aria-label="Primary">
                <a class="underlined" href="../../index.html" aria-label="(Scanner)"><span class="nav-full">(Scanner)</span><span class="nav-short" aria-hidden="true">(Scan)</span></a>
                <a class="underlined" href="../../published.html" aria-label="(Releases)" aria-current="location"><span class="nav-full">(Releases)</span><span class="nav-short" aria-hidden="true">(Public)</span></a>
                <a class="underlined" href="../../dictionaries.html" aria-label="(Dictionary)"><span class="nav-full">(Dictionary)</span><span class="nav-short" aria-hidden="true">(Words)</span></a>
                <a class="underlined" href="../../settings.html" aria-label="(Settings)"><span class="nav-full">(Settings)</span><span class="nav-short" aria-hidden="true">(Setup)</span></a>
            </nav>
            <a class="button primary header-cta" href="#results"><span>Results</span><span class="cta-arrow" aria-hidden="true">↘</span></a>
        </div>
    </header>

    <main>
        <section id="top" class="subpage-hero" data-surface="sodium" aria-labelledby="page-heading">
            <div class="wrap">
                <div class="page-rail swiss micro">
                    <span class="section-index">(Published scan)</span>
                    <span class="crosshair" aria-hidden="true"></span>
                    <button type="button" class="bare underlined motion-toggle" data-motion-toggle aria-pressed="false">(Motion: off)</button>
                </div>
                <div class="page-masthead swiss">
                    <div class="page-lead">
                        <h1 id="page-heading" class="headline page-title" data-reveal>{title}</h1>
                        <p>{description}</p>
                    </div>
                    <div class="page-aside">
                        <svg class="page-art" data-page-art="releases" viewBox="0 0 36 20" preserveAspectRatio="xMidYMid slice" shape-rendering="crispEdges" aria-hidden="true"></svg>
                        <div class="page-fact">
                            <span class="micro">No registration record</span>
                            <div class="display-number page-fact-count" data-display-number><span>{result_count}</span><svg aria-hidden="true" shape-rendering="crispEdges"></svg></div>
                        </div>
                    </div>
                </div>
                <dl class="report-facts swiss">
                    <div><dt class="micro">Scan finished</dt><dd><time>{scan_time}</time></dd></div>
                    <div><dt class="micro">Release slug</dt><dd>{slug}</dd></div>
                </dl>
            </div>
        </section>

        <section id="results" class="section" data-surface="paper" aria-labelledby="results-heading">
            <div class="wrap">
                <div class="resource-heading swiss">
                    <span class="section-index micro">(01 / Report)</span>
                    <h2 id="results-heading" class="headline" data-reveal>Domain candidates.</h2>
                    <p>No registration record was found. Purchase availability is not confirmed. / 不代表注册商确认可购买</p>
                </div>
                <div class="report-controls">
                    <button type="button" id="btn-toggle-filters-mobile-trigger" class="button report-filters-toggle" aria-expanded="false" aria-controls="sidebar">Show filters / 显示筛选</button>
                </div>
                <div class="swiss">
                    <aside id="sidebar" class="panel report-filters" data-surface="ink" aria-labelledby="filters-heading">
                        <div class="panel-header"><h3 id="filters-heading">Filters / 筛选</h3></div>
                        <div class="panel-body stack">
                            <fieldset>
                                <legend class="micro">Search mode / 检索模式</legend>
                                <div class="segmented search-mode-tabs">
                                    <button type="button" class="tab-btn" data-mode="text" aria-pressed="true">Text</button>
                                    <button type="button" class="tab-btn" data-mode="wildcard" aria-pressed="false">Wildcard</button>
                                    <button type="button" class="tab-btn" data-mode="regex" aria-pressed="false">Regex</button>
                                </div>
                            </fieldset>
                            <div class="field">
                                <label for="search">Pattern / 关键词</label>
                                <input id="search" type="search" placeholder="Filter domains…" aria-describedby="regex-error">
                                <p id="regex-error" class="field-help" role="alert" data-error hidden></p>
                            </div>
                            <fieldset>
                                <legend class="micro">Structure / 常见结构</legend>
                                <div class="action-row pattern-chips">
                                    <button type="button" class="button small chip" data-pattern="AAAA" aria-pressed="false">AAAA</button>
                                    <button type="button" class="button small chip" data-pattern="AABB" aria-pressed="false">AABB</button>
                                    <button type="button" class="button small chip" data-pattern="ABAB" aria-pressed="false">ABAB</button>
                                    <button type="button" class="button small chip" data-pattern="ABBA" aria-pressed="false">ABBA</button>
                                    <button type="button" class="button small chip" data-pattern="AAAB" aria-pressed="false">AAAB</button>
                                    <button type="button" class="button small chip" data-pattern="ABBB" aria-pressed="false">ABBB</button>
                                </div>
                            </fieldset>
                            <div class="field">
                                <label for="exclude">Exclude characters / 排除字符</label>
                                <input id="exclude" type="text" placeholder="e.g. j, q, x, z">
                            </div>
                            <fieldset>
                                <legend class="micro">Composition / 字符特征</legend>
                                <label class="check-line"><input type="checkbox" id="filter-vowels-only"> Only vowels / 仅元音</label>
                                <label class="check-line"><input type="checkbox" id="filter-consonants-only"> Only consonants / 仅辅音</label>
                                <label class="check-line"><input type="checkbox" id="filter-no-vowels"> No vowels / 排除元音</label>
                                <label class="check-line"><input type="checkbox" id="filter-alternating"> Alternating / 元辅交替</label>
                            </fieldset>
                            <button type="button" id="btn-export" class="button primary" disabled>Download TXT / 下载域名</button>
                            <button type="button" id="btn-reset" class="button">Reset filters / 重置筛选</button>
                            <p id="download-status" class="view-summary" role="status" hidden></p>
                        </div>
                    </aside>
                    <div class="report-results">
                        <p id="summary" class="report-summary view-summary" role="status">Loading published data / 正在加载数据…</p>
                        <div id="rows" class="report-rows" aria-label="Matching domains">
                            <p class="view-message">Loading domains…</p>
                        </div>
                        <div id="load-more-container" class="report-load-more" hidden>
                            <button id="load-more" class="button" type="button">Show more domains / 显示更多</button>
                        </div>
                    </div>
                </div>
            </div>
        </section>
    </main>

    <footer class="site-footer" data-surface="ink">
        <div class="wrap swiss">
            <a class="footer-brand" href="../../published.html">Release index ↗</a>
            <div class="footer-links micro">
                <a class="underlined" href="#top">Back to top ↑</a>
                <button type="button" class="bare underlined motion-toggle" data-motion-toggle aria-pressed="false">(Motion: off)</button>
            </div>
        </div>
    </footer>
    <canvas class="cursor-trail" aria-hidden="true"></canvas>
    <canvas class="pixel-wipe" aria-hidden="true" hidden></canvas>
    <script>{PIXEL_SCRIPT}</script>
    <script>{REPORT_SCRIPT}</script>
</body>
</html>
"##,
    )
}

fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_index_html_escapes_title_and_description() {
        let html = render_index_html(&PublishedPageMeta {
            id: "id-1".to_string(),
            slug: "scan-1".to_string(),
            scan_id: "scan-id".to_string(),
            title: "<unsafe>".to_string(),
            description: Some("\"quoted\"".to_string()),
            suffix: ".com".to_string(),
            pattern: "a".to_string(),
            length: 4,
            result_count: 3,
            published_at: "2026-04-21T12:00:00Z".to_string(),
            scan_finished_at: "2026-04-21T12:00:00Z".to_string(),
            updated_at: "2026-04-21T12:00:00Z".to_string(),
        });

        assert!(html.contains("&lt;unsafe&gt;"));
        assert!(html.contains("&quot;quoted&quot;"));
        assert!(!html.contains("<unsafe>"));
    }
}
