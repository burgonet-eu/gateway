// Login state of the admin pages. The permissions are enforced by the server:
// this script only adapts what is displayed.
//
// Elements with data-roles="admin auditor" are hidden from the other roles.
(() => {
    const originalFetch = window.fetch.bind(window);
    const isLoginPage = location.pathname === '/login.html';

    function showLogin() {
        const page = location.pathname + location.search;
        location.assign('/login.html?' + new URLSearchParams({ return_to: page }));
    }

    // Resolves to {open, methods, user, role, csrf_token}
    window.auth = originalFetch('/auth/me').then(response => response.json());

    // Adds the CSRF token to the requests that change something, and asks to log in when needed.
    window.fetch = async (resource, options = {}) => {
        const url = new URL(resource instanceof Request ? resource.url : resource, location.href);
        if (url.origin !== location.origin) {
            return originalFetch(resource, options);
        }
        const request = new Request(resource, options);
        const { csrf_token } = await window.auth;
        if (csrf_token && !['GET', 'HEAD'].includes(request.method)) {
            request.headers.set('X-CSRF-Token', csrf_token);
        }
        const response = await originalFetch(request);
        if (response.status === 401 && !isLoginPage) {
            showLogin();
        }
        return response;
    };

    async function logout() {
        const response = await window.fetch('/auth/logout', { method: 'POST' });
        if (response.ok) {
            location.assign((await response.json()).redirect);
        } else {
            // The session has been replaced in another tab.
            location.reload();
        }
    }

    function showUser(state) {
        const navbar = document.querySelector('.navbar');
        if (!navbar || isLoginPage) {
            return;
        }
        const box = document.createElement('span');
        box.className = 'auth-status';
        box.style.cssText = 'margin-left: auto; white-space: nowrap;';
        if (state.open) {
            box.textContent = '⚠️ No authentication';
            box.title = 'Configure admin_auth to protect this service';
        } else if (state.user) {
            box.textContent = `${state.user} (${state.role}) `;
            const button = document.createElement('button');
            button.textContent = 'Log out';
            button.addEventListener('click', logout);
            box.append(button);
        }
        navbar.append(box);
    }

    document.addEventListener('DOMContentLoaded', async () => {
        const state = await window.auth;
        if (!state.role && !isLoginPage) {
            showLogin();
            return;
        }
        document.querySelectorAll('[data-roles]').forEach(element => {
            element.hidden = !element.dataset.roles.split(' ').includes(state.role);
        });
        showUser(state);
    });
})();
