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

    const PAGES = [
        ['tokens.html', 'Tokens'],
        ['usage.html', 'Usage'],
        ['catalogue.html', 'Catalogue'],
        ['accounts.html', 'Accounts'],
        ['groups.html', 'Groups', 'admin auditor'],
        ['mcp.html', 'MCP', 'admin auditor'],
        ['audit.html', 'Audit', 'admin auditor'],
    ];

    /** Fills the navigation bar, the same in all the pages. */
    function showNavigation(navbar) {
        const brand = document.createElement('a');
        brand.className = 'brand';
        brand.href = '/';
        const image = document.createElement('img');
        image.src = 'wordmark.webp';
        image.alt = 'Burgonet, home';
        image.width = 119;
        image.height = 18;
        brand.append(image);
        const nav = document.createElement('nav');
        nav.setAttribute('aria-label', 'Pages');
        for (const [page, name, roles] of PAGES) {
            const link = document.createElement('a');
            link.href = page;
            link.textContent = name;
            if (roles) {
                // Shown once the role is known
                link.dataset.roles = roles;
                link.hidden = true;
            }
            if (location.pathname === `/${page}`) {
                link.setAttribute('aria-current', 'page');
            }
            nav.append(link);
        }
        navbar.append(brand, nav);
    }

    function showUser(navbar, state) {
        const box = document.createElement('div');
        box.className = 'auth-status';
        if (state.open) {
            box.classList.add('open');
            box.textContent = 'No authentication';
            box.title = 'Anyone who reaches this address is an admin. Configure admin_auth to protect it.';
        } else if (state.user) {
            const button = document.createElement('button');
            button.className = 'small';
            button.textContent = 'Log out';
            button.addEventListener('click', logout);
            box.append(state.user === state.role ? state.user : `${state.user} (${state.role})`, button);
        }
        navbar.append(box);
    }

    /** Copies a text, and says so in the button. */
    window.copyText = async (button, text) => {
        const label = button.textContent;
        try {
            await navigator.clipboard.writeText(text);
            button.textContent = 'Copied';
        } catch {
            // Only possible with https or on this computer
            button.textContent = 'Select it to copy';
        }
        setTimeout(() => { button.textContent = label; }, 2000);
    };

    document.addEventListener('DOMContentLoaded', async () => {
        const navbar = document.querySelector('.navbar');
        if (navbar) {
            showNavigation(navbar);
        }
        const state = await window.auth;
        if (!state.role && !isLoginPage) {
            showLogin();
            return;
        }
        document.querySelectorAll('[data-roles]').forEach(element => {
            element.hidden = !element.dataset.roles.split(' ').includes(state.role);
        });
        if (navbar) {
            showUser(navbar, state);
            // On a small screen, the current page can be out of sight.
            const nav = navbar.querySelector('nav');
            const current = nav.querySelector('[aria-current]');
            nav.scrollLeft = current ? current.offsetLeft - nav.offsetLeft - 20 : 0;
        }
    });
})();
