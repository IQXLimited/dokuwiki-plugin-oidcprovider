/**
 * oidcprovider admin page helpers. Everything is scoped to .plugin_oidcprovider and does nothing
 * elsewhere (DokuWiki loads plugin scripts on every page).
 */
(function () {
    'use strict';

    function lang(key, fallback) {
        try {
            return LANG.plugins.oidcprovider[key] || fallback;
        } catch (e) {
            return fallback;
        }
    }

    function init() {
        var root = document.querySelector('.plugin_oidcprovider');
        if (!root) return;

        // copy buttons: data-oidc-copy="<element id>"
        root.addEventListener('click', function (e) {
            var btn = e.target.closest('[data-oidc-copy]');
            if (!btn) return;
            var el = document.getElementById(btn.getAttribute('data-oidc-copy'));
            if (!el) return;
            var text = 'value' in el ? el.value : el.textContent;
            var done = function () {
                var old = btn.textContent;
                btn.textContent = lang('copied', 'Copied');
                setTimeout(function () { btn.textContent = old; }, 1500);
            };
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(text).then(done);
            } else {
                var range = document.createRange();
                range.selectNodeContents(el);
                var sel = window.getSelection();
                sel.removeAllRanges();
                sel.addRange(range);
                if ('select' in el) el.select();
                document.execCommand('copy');
                done();
            }
        });

        // "Use standard groups": <prefix><slug of name>, <prefix><slug>_admin
        root.addEventListener('click', function (e) {
            var btn = e.target.closest('[data-oidc-suggest]');
            if (!btn) return;
            var target = document.getElementById(btn.getAttribute('data-oidc-suggest'));
            var from = document.getElementById(btn.getAttribute('data-oidc-from'));
            var slug = (from && from.value || '').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
            if (!target || !slug) {
                if (from) from.focus();
                return;
            }
            var prefix = btn.getAttribute('data-oidc-prefix') || '';
            target.value = prefix + slug + ', ' + prefix + slug + '_admin';
            target.focus();
        });

        // clicking an existing group chip adds it to the allowed groups
        root.addEventListener('click', function (e) {
            var chip = e.target.closest('[data-oidc-addgroup]');
            if (!chip) return;
            var target = document.getElementById(chip.getAttribute('data-oidc-target'));
            if (!target) return;
            var g = chip.getAttribute('data-oidc-addgroup');
            var list = target.value.split(/[\s,]+/).filter(Boolean);
            if (list.indexOf(g) === -1) list.push(g);
            target.value = list.join(', ');
        });

        // bulk tool: show the "new group" box when "New group…" is chosen
        var sel = root.querySelector('[data-oidc-newgroup]');
        if (sel) {
            var box = document.getElementById(sel.getAttribute('data-oidc-newgroup'));
            var sync = function () {
                box.hidden = sel.value !== '__new';
                if (!box.hidden) box.required = true; else box.required = false;
            };
            sel.addEventListener('change', sync);
            sync();
        }

        // access grid: track changes, column toggles, warn before leaving unsaved
        var grid = root.querySelector('[data-oidc-grid]');
        if (grid) {
            var boxes = grid.querySelectorAll('input[type=checkbox][data-col]');
            var bar = grid.querySelector('[data-oidc-savebar]');
            var label = grid.querySelector('[data-oidc-changes]');
            var submitting = false;
            boxes.forEach(function (b) { b.dataset.orig = b.checked ? '1' : '0'; });

            var update = function () {
                var n = 0;
                grid.querySelectorAll('tbody tr').forEach(function (tr) {
                    var changed = false;
                    tr.querySelectorAll('input[type=checkbox][data-col]').forEach(function (b) {
                        if ((b.checked ? '1' : '0') !== b.dataset.orig) {
                            n++;
                            changed = true;
                        }
                    });
                    tr.classList.toggle('oidc-changed', changed);
                });
                if (label) {
                    label.textContent = n ? label.getAttribute('data-some').replace('%d', n) : label.getAttribute('data-none');
                }
                if (bar) bar.classList.toggle('oidc-dirty', n > 0);
                return n;
            };
            grid.addEventListener('change', update);
            grid.addEventListener('click', function (e) {
                var btn = e.target.closest('[data-oidc-col]');
                if (!btn) return;
                var col = btn.getAttribute('data-oidc-col');
                var inCol = grid.querySelectorAll('input[type=checkbox][data-col="' + col + '"]:not(:disabled)');
                var allOn = Array.prototype.every.call(inCol, function (b) { return b.checked; });
                inCol.forEach(function (b) { b.checked = !allOn; });
                update();
            });
            grid.addEventListener('submit', function () { submitting = true; });
            window.addEventListener('beforeunload', function (e) {
                if (!submitting && update() > 0) {
                    e.preventDefault();
                    e.returnValue = lang('unsaved', 'You have unsaved changes.');
                    return e.returnValue;
                }
            });
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();

/**
 * App form: "Require PKCE" only applies to web apps (desktop and mobile apps always need it).
 */
(function () {
    function sync(form) {
        var type = form.querySelector('input[name="type"]:checked');
        var isPublic = type && type.value === 'public';
        form.querySelectorAll('[data-oidc-confidential-only]').forEach(function (el) {
            el.hidden = !!isPublic;
        });
    }
    document.addEventListener('change', function (e) {
        if (e.target.matches && e.target.matches('.plugin_oidcprovider input[name="type"]')) sync(e.target.form);
    });
    document.addEventListener('DOMContentLoaded', function () {
        document.querySelectorAll('.plugin_oidcprovider form').forEach(function (f) {
            if (f.querySelector('input[name="type"]')) sync(f);
        });
    });
})();
