// Please see documentation at https://learn.microsoft.com/aspnet/core/client-side/bundling-and-minification
// for details on configuring this project to bundle and minify static web assets.

// Status buttons + search box on the Protocols page (Views/Protocols/Index.cshtml).
// Filters the table rows in the browser and keeps the choice in the address (?status=...&q=...)
// so a refresh or the Back button shows the same results.
document.addEventListener('DOMContentLoaded', function () {
    var container = document.querySelector('[data-protocol-filter]');
    if (!container) return;

    var buttons = container.querySelectorAll('[data-filter-status]');
    var search = container.querySelector('[data-filter-search]');
    var rows = container.querySelectorAll('tbody tr[data-status]');
    var emptyRow = container.querySelector('[data-filter-empty]');

    var params = new URLSearchParams(window.location.search);
    var status = params.get('status') || '';
    search.value = params.get('q') || '';

    function apply() {
        var text = search.value.trim().toLowerCase();
        var shown = 0;

        rows.forEach(function (row) {
            var match = (!status || row.getAttribute('data-status') === status) &&
                        (!text || row.getAttribute('data-search').indexOf(text) !== -1);
            row.hidden = !match;
            if (match) shown++;
        });

        if (emptyRow) emptyRow.hidden = shown > 0 || rows.length === 0;

        buttons.forEach(function (button) {
            var active = button.getAttribute('data-filter-status') === status;
            button.classList.toggle('btn-dark', active);
            button.classList.toggle('btn-outline-secondary', !active);
            button.setAttribute('aria-pressed', active ? 'true' : 'false');
        });

        var url = new URL(window.location.href);
        if (status) url.searchParams.set('status', status); else url.searchParams.delete('status');
        if (text) url.searchParams.set('q', search.value.trim()); else url.searchParams.delete('q');
        window.history.replaceState(null, '', url);
    }

    buttons.forEach(function (button) {
        button.addEventListener('click', function () {
            status = button.getAttribute('data-filter-status');
            apply();
        });
    });
    search.addEventListener('input', apply);

    apply();
});

// Add a Co-PI, inside the submission pop-up (Views/Protocols/_SubmissionDetails.cshtml).
// "Find account" shows the matching account to confirm; "Add as Co-PI" saves it and
// reloads the pop-up so the new Co-PI is listed. Messages show in [data-copi-result].
document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!form.matches('[data-copi-lookup], [data-copi-add]')) return;
    event.preventDefault();

    var modal = document.getElementById('submissionModal');
    var result = modal.querySelector('[data-copi-result]');
    var button = form.querySelector('button[type="submit"]');
    var isAdd = form.matches('[data-copi-add]');
    if (button) button.disabled = true;

    fetch(form.action, { method: 'POST', body: new FormData(form), credentials: 'same-origin' })
        .then(function (response) {
            if (response.redirected && response.url.indexOf('/Account/Login') !== -1) {
                window.location.href = response.url;
                throw new Error('login required');
            }
            return response.text().then(function (html) {
                return { ok: response.ok, status: response.status, html: html };
            });
        })
        .then(function (res) {
            if (res.ok && isAdd) {
                modal.querySelector('.modal-content').innerHTML = res.html;
                var section = modal.querySelector('[data-copi-section]');
                if (section) section.scrollIntoView({ block: 'nearest' });
            } else if (res.ok || res.status === 422) {
                result.innerHTML = res.html;   // confirmation card, or why the account can't be added
            } else {
                throw new Error('HTTP ' + res.status);
            }
        })
        .catch(function (error) {
            if (error.message === 'login required') return;
            result.innerHTML = '<div class="alert alert-danger mb-0" role="alert">Something went wrong. Please try again.</div>';
        })
        .finally(function () {
            if (button) button.disabled = false;
        });
});

// View Submission / Check Status pop-up (Views/Shared/_SubmissionModal.cshtml).
// Loads the clicked protocol's details from the server each time the pop-up opens.
document.addEventListener('show.bs.modal', function (event) {
    var modal = event.target;
    if (modal.id !== 'submissionModal') return;

    var trigger = event.relatedTarget;
    var protocolId = trigger ? trigger.getAttribute('data-protocol-id') : null;
    var content = modal.querySelector('.modal-content');

    content.innerHTML =
        '<div class="modal-body text-center py-5">' +
        '<div class="spinner-border" role="status"><span class="visually-hidden">Loading...</span></div>' +
        '</div>';

    if (!protocolId) return;

    fetch(modal.getAttribute('data-details-url') + '/' + encodeURIComponent(protocolId), { credentials: 'same-origin' })
        .then(function (response) {
            // Login expired: the server redirected to the login page, so go there.
            if (response.redirected && response.url.indexOf('/Account/Login') !== -1) {
                window.location.href = response.url;
                throw new Error('login required');
            }
            if (!response.ok) throw new Error('HTTP ' + response.status);
            return response.text();
        })
        .then(function (html) {
            content.innerHTML = html;
        })
        .catch(function (error) {
            if (error.message === 'login required') return;
            content.innerHTML =
                '<div class="modal-header"><h2 class="modal-title fs-5" id="submissionModalLabel">Couldn\'t load this proposal</h2>' +
                '<button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button></div>' +
                '<div class="modal-body">Please close this window and try again. If it keeps happening, check your connection to the database.</div>';
        });
});

// Admin and reviewer actions inside the pop-up (forms marked data-modal-action in
// Views/Admin/_ProtocolDetails.cshtml and Views/Reviewer/_ProtocolDetails.cshtml).
// The server answers with the refreshed pop-up (200) or a message saying why not (422),
// which is shown in the form's [data-action-result].
// Any form with data-confirm asks first. (Inline onsubmit handlers would be blocked by the
// Content-Security-Policy set in Program.cs.)
document.addEventListener('submit', function (event) {
    var form = event.target;
    var confirmText = form.getAttribute('data-confirm');
    if (confirmText && !window.confirm(confirmText)) {
        event.preventDefault();
        return;
    }
    if (!form.matches('[data-modal-action]')) return;
    event.preventDefault();

    var modal = form.closest('.modal');
    var content = modal.querySelector('.modal-content');
    var result = form.querySelector('[data-action-result]');
    var button = form.querySelector('button[type="submit"]');
    if (button) button.disabled = true;

    fetch(form.action, { method: 'POST', body: new FormData(form), credentials: 'same-origin' })
        .then(function (response) {
            if (response.redirected && response.url.indexOf('/Account/Login') !== -1) {
                window.location.href = response.url;
                throw new Error('login required');
            }
            return response.text().then(function (html) {
                return { ok: response.ok, status: response.status, html: html };
            });
        })
        .then(function (res) {
            if (res.ok) {
                content.innerHTML = res.html;
                // The list behind the pop-up (monitored proposals, search results) is now out of date.
                modal.setAttribute('data-changed', '1');
            } else if (res.status === 422 && result) {
                result.innerHTML = res.html;
            } else {
                throw new Error('HTTP ' + res.status);
            }
        })
        .catch(function (error) {
            if (error.message === 'login required') return;
            if (result) result.innerHTML = '<div class="alert alert-danger mb-0" role="alert">Something went wrong. Please try again.</div>';
        })
        .finally(function () {
            if (button) button.disabled = false;
        });
});

// After an action changed something in the pop-up, refresh the page when it closes so the
// tables and counters behind it are up to date.
document.addEventListener('hidden.bs.modal', function (event) {
    if (event.target.getAttribute('data-changed') === '1') window.location.reload();
});

// Forms marked data-submit-once (Submit Proposal, Create Account): after the first click the
// button is disabled and says "Submitting…", so a double-click or an impatient second click
// during a slow upload doesn't send the form twice. The server also ignores repeats.
document.addEventListener('submit', function (event) {
    var form = event.target;
    if (event.defaultPrevented || !form.matches('[data-submit-once]')) return;

    if (form.dataset.submitting === 'true') {
        event.preventDefault();
        return;
    }
    form.dataset.submitting = 'true';
    form.querySelectorAll('button[type="submit"]').forEach(function (button) {
        button.disabled = true;
        button.dataset.originalText = button.textContent;
        button.textContent = 'Submitting\u2026';
    });
});

// Coming back with the browser's Back button shows the page from cache: make the buttons usable again.
window.addEventListener('pageshow', function () {
    document.querySelectorAll('form[data-submit-once]').forEach(function (form) {
        delete form.dataset.submitting;
        form.querySelectorAll('button[type="submit"]').forEach(function (button) {
            button.disabled = false;
            if (button.dataset.originalText) button.textContent = button.dataset.originalText;
        });
    });
});


// Show/hide password button (Login, Create Account, Reset Password).
// Every password box on the site gets a "Show" button next to it, so people can check what they
// typed. It's added here instead of in each page, so new password boxes get it automatically.
// Before the form is sent (or when the page comes back with the Back button) the password is
// hidden again, so it never stays visible on screen.
document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('input[type="password"]').forEach(function (input) {
        if (input.closest('.input-group')) return;   //already has buttons next to it

        var group = document.createElement('div');
        group.className = 'input-group';
        input.parentNode.insertBefore(group, input);
        group.appendChild(input);

        var button = document.createElement('button');
        button.type = 'button';   // only toggles; never submits the form
        button.className = 'btn btn-outline-secondary password-toggle';
        if (input.id) button.setAttribute('aria-controls', input.id);
        group.appendChild(button);

        input.dataset.passwordToggle = 'true';
        setPasswordVisible(input, button, false);

        button.addEventListener('click', function () {
            setPasswordVisible(input, button, input.type === 'password');
            input.focus();
        });
    });
});

function setPasswordVisible(input, button, visible) {
    input.type = visible ? 'text' : 'password';
    button.textContent = visible ? 'Hide' : 'Show';
    button.setAttribute('aria-pressed', visible ? 'true' : 'false');
    button.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
}

function hideAllPasswords(root) {
    root.querySelectorAll('input[data-password-toggle]').forEach(function (input) {
        var button = input.parentNode.querySelector('.password-toggle');
        if (button) setPasswordVisible(input, button, false);
    });
}

document.addEventListener('submit', function (event) { hideAllPasswords(event.target); });
window.addEventListener('pageshow', function () { hideAllPasswords(document); });

