<?php

// Copy this file to config.php and edit it. config.php is ignored by git.

return [
    'sites' => [
        [
            'name' => 'Example',
            'url' => 'https://example.com/',
            // 'email_domain' => 'example.com',   // default: the host without "www."
            // 'dkim_selectors' => ['default'],    // as shown by your mail provider
            // 'email_checks' => false,            // for a site that sends no mail
            // 'check_links' => false,
            // 'expect_text' => 'Example Domain',  // fail when the page lacks this text
        ],
    ],

    'alerts' => [
        // Leave "to" empty to send no email.
        'to' => '',
        // Use an address on your own domain, or the message may be treated as spam.
        'from' => '',
        // A change must be seen this many runs in a row before it is reported.
        'confirm_after' => 2,
    ],

    'status_page' => [
        'enabled' => true,
        'title' => 'Service status',
        // true also shows record contents, IP addresses and broken URLs to every visitor.
        'show_details' => false,
        'stale_after_minutes' => 30,
    ],

    // Defaults, change them only if you need to.
    // 'timeout' => 10,              // seconds for one connection or request
    // 'slow_ms' => 3000,            // a slower page is a warning
    // 'ssl_warn_days' => 14,        // warn when the certificate has fewer days left
    // 'max_pages' => 5,             // pages read for the link check
    // 'max_links' => 50,            // links tested per site
    // 'link_delay_ms' => 300,       // pause between link requests
    // 'link_budget_seconds' => 120, // the link check of one site stops after this
    // 'links_every_hours' => 24,
    // 'history_days' => 90,
    // 'database' => __DIR__ . '/data/health.sqlite',
    // 'user_agent' => 'my-monitor/1.0 (+https://example.com/)',
    // 'ca_file' => '/path/to/cacert.pem', // only if certificates fail on your host
];
