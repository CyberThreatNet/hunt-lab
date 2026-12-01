-- Defensive audit for GHSA-5x85-g4vc-gq53 (4HTTP2SHELL / 4HTTP2ROOT).
-- Source: Cacti advisory https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53
-- Inspect the settings_user table for non-numeric values in numeric preferences.
-- Read-only. Does not change data. Run against a copy or with a read-only account where you can.
-- Do not treat a hit as proof of successful command execution. Investigate the value and the user.

SELECT user_id, name, value
FROM settings_user
WHERE name IN (
    'preview_graphs_per_page',
    'treeview_graphs_per_page',
    'realtime_interval',
    'min_tree_width',
    'max_tree_width',
    'page_refresh'
)
AND value IS NOT NULL
AND value NOT REGEXP '^[0-9]+$';
