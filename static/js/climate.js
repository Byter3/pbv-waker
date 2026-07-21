(function () {
    'use strict';

    const app = document.getElementById('climate-app');
    if (!app) return;

    const grid = document.getElementById('climate-grid');
    const cardTemplate = document.getElementById('climate-card-template');
    const pageStatus = document.getElementById('climate-page-status');
    const syncTime = document.getElementById('climate-sync-time');
    const refreshButton = document.getElementById('climate-refresh-button');
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');

    const refreshInterval = Number(app.dataset.refreshInterval) || 30000;
    const units = new Map();
    const cards = new Map();
    const temperatureTimers = new Map();
    let csrfToken = csrfMeta ? csrfMeta.content : '';
    let loading = false;
    let lastLoadedAt = 0;

    class ClimateApiError extends Error {
        constructor(message, status) {
            super(message);
            this.name = 'ClimateApiError';
            this.status = status;
        }
    }

    function asNumber(value, fallback) {
        const parsed = Number(value);
        return Number.isFinite(parsed) ? parsed : fallback;
    }

    function asNullableNumber(value) {
        if (value === null || value === undefined || value === '') return null;
        const parsed = Number(value);
        return Number.isFinite(parsed) ? parsed : null;
    }

    function clamp(value, minimum, maximum) {
        return Math.min(maximum, Math.max(minimum, value));
    }

    function normalizeUnit(raw) {
        const stateName = String(raw.state || '').toLowerCase();
        const key = String(raw.key || raw.id || '').trim();
        const minimum = asNumber(raw.min_temperature ?? raw.min_temp, 17);
        const maximum = asNumber(raw.max_temperature ?? raw.max_temp, 30);
        const temperature = asNullableNumber(raw.temperature ?? raw.target_temperature);
        const available = raw.available !== false && stateName !== 'unavailable' && stateName !== 'unknown';
        const isOn = raw.is_on === true || raw.is_on === 'true' || stateName === 'cool';
        const fanMode = String(raw.fan_mode || raw.fan || 'auto').toLowerCase();

        return {
            key: key,
            name: String(raw.name || raw.friendly_name || key || 'Air conditioner'),
            room: String(raw.room || raw.area || 'Office'),
            available: available,
            isOn: available && isOn,
            temperature: temperature === null ? null : clamp(temperature, minimum, maximum),
            fanMode: /^(auto|level[1-5])$/.test(fanMode) ? fanMode : 'auto',
            minTemperature: minimum,
            maxTemperature: maximum,
            temperatureStep: Math.max(0.5, asNumber(raw.temperature_step ?? raw.target_temp_step, 1))
        };
    }

    function updateCsrfToken(token) {
        if (!token || typeof token !== 'string') return;
        csrfToken = token;
        if (csrfMeta) csrfMeta.content = token;
    }

    async function requestJson(url, options) {
        const requestOptions = Object.assign({ method: 'GET' }, options || {});
        const headers = Object.assign({ Accept: 'application/json' }, requestOptions.headers || {});

        if (requestOptions.body !== undefined) {
            headers['Content-Type'] = 'application/json';
        }
        if (csrfToken && requestOptions.method !== 'GET') {
            // Support the conventional Flask header and the explicit climate API header.
            headers['X-CSRFToken'] = csrfToken;
            headers['X-CSRF-Token'] = csrfToken;
        }

        const response = await fetch(url, Object.assign({}, requestOptions, {
            credentials: 'same-origin',
            headers: headers
        }));

        if (response.redirected && /\/login(?:\?|$)/.test(response.url)) {
            throw new ClimateApiError('Your session has expired. Please sign in again.', 401);
        }

        let payload = null;
        try {
            payload = await response.json();
        } catch (error) {
            throw new ClimateApiError('Home Assistant returned an unexpected response.', response.status);
        }

        if (!response.ok || !payload || payload.status === 'error') {
            const message = payload && payload.message
                ? payload.message
                : 'The climate command could not be completed.';
            throw new ClimateApiError(message, response.status);
        }

        return payload;
    }

    function setPageStatus(type, message) {
        if (!message) {
            pageStatus.hidden = true;
            pageStatus.textContent = '';
            pageStatus.className = 'climate-page-status';
            return;
        }

        pageStatus.hidden = false;
        pageStatus.textContent = message;
        pageStatus.className = 'climate-page-status climate-page-status--' + type;
    }

    function formatTemperature(value) {
        if (!Number.isFinite(value)) return '—';
        return Number.isInteger(value) ? String(value) : value.toFixed(1);
    }

    function fanLabel(mode) {
        if (mode === 'auto') return 'Auto';
        return 'Speed ' + mode.replace('level', '');
    }

    function createCard(unit) {
        const card = cardTemplate.content.firstElementChild.cloneNode(true);
        card.dataset.key = unit.key;
        grid.appendChild(card);
        cards.set(unit.key, card);
        return card;
    }

    function setFeedback(unit, type, message, clearAfter) {
        unit.feedbackType = type || '';
        unit.feedbackMessage = message || '';
        unit.feedbackRevision = (unit.feedbackRevision || 0) + 1;
        const revision = unit.feedbackRevision;

        if (clearAfter) {
            window.setTimeout(function () {
                if (unit.feedbackRevision !== revision || unit.pendingKind) return;
                unit.feedbackType = '';
                unit.feedbackMessage = '';
                renderUnit(unit);
            }, clearAfter);
        }
    }

    function renderUnit(unit) {
        const card = cards.get(unit.key) || createCard(unit);
        const displayedTemperature = Number.isFinite(unit.draftTemperature)
            ? unit.draftTemperature
            : unit.temperature;
        const queuedTemperature = unit.pendingKind === 'temperature-queued';
        const networkBusy = Boolean(unit.pendingKind && !queuedTemperature);
        const anyPending = Boolean(unit.pendingKind);
        const canAdjustTemperature = unit.available && unit.isOn && (!anyPending || queuedTemperature);

        card.classList.toggle('is-loading', false);
        card.classList.toggle('is-on', unit.available && unit.isOn);
        card.classList.toggle('is-off', unit.available && !unit.isOn);
        card.classList.toggle('is-unavailable', !unit.available);
        card.classList.toggle('is-pending', anyPending);
        card.classList.toggle('is-error', unit.feedbackType === 'error');
        card.setAttribute('aria-busy', networkBusy ? 'true' : 'false');
        card.setAttribute('aria-label', unit.name + ' climate controls');

        card.querySelector('.climate-card__room').textContent = unit.room;
        card.querySelector('.climate-card__name').textContent = unit.name;

        const statusText = card.querySelector('.climate-status-badge__text');
        statusText.textContent = !unit.available ? 'Unavailable' : (unit.isOn ? 'On' : 'Off');

        const powerButton = card.querySelector('[data-action="power"]');
        powerButton.disabled = !unit.available || anyPending;
        powerButton.setAttribute('aria-pressed', unit.isOn ? 'true' : 'false');
        powerButton.setAttribute('aria-label', (unit.isOn ? 'Turn off ' : 'Turn on ') + unit.name);
        powerButton.querySelector('.climate-power-button__text').textContent = unit.isOn ? 'Turn off' : 'Turn on';

        const dial = card.querySelector('.climate-dial');
        const range = Math.max(1, unit.maxTemperature - unit.minTemperature);
        const progress = Number.isFinite(displayedTemperature)
            ? clamp((displayedTemperature - unit.minTemperature) / range, 0, 1)
            : 0;
        dial.style.setProperty('--temperature-angle', (progress * 270).toFixed(1) + 'deg');
        dial.setAttribute('aria-label', Number.isFinite(displayedTemperature)
            ? 'Target temperature ' + formatTemperature(displayedTemperature) + ' degrees Celsius'
            : 'Target temperature unavailable');
        dial.querySelector('.climate-dial__value strong').textContent = formatTemperature(displayedTemperature);
        dial.querySelector('.climate-dial__state').textContent = !unit.available
            ? 'No connection'
            : (unit.isOn ? 'Cooling · HA state' : 'Off · HA state');

        const temperatureReadout = card.querySelector('.climate-temperature-readout__value');
        temperatureReadout.textContent = formatTemperature(displayedTemperature) + ' °C';

        const downButton = card.querySelector('[data-action="temperature-down"]');
        const upButton = card.querySelector('[data-action="temperature-up"]');
        downButton.disabled = !canAdjustTemperature || !Number.isFinite(displayedTemperature)
            || displayedTemperature <= unit.minTemperature;
        upButton.disabled = !canAdjustTemperature || !Number.isFinite(displayedTemperature)
            || displayedTemperature >= unit.maxTemperature;

        card.querySelectorAll('[data-action="fan"]').forEach(function (button) {
            const selected = button.dataset.fanMode === unit.fanMode;
            button.classList.toggle('is-selected', selected);
            button.setAttribute('aria-pressed', selected ? 'true' : 'false');
            button.disabled = !unit.available || !unit.isOn || anyPending;
        });

        const feedback = card.querySelector('.climate-card__feedback');
        if (anyPending) {
            feedback.textContent = unit.feedbackMessage || 'Sending command…';
            feedback.dataset.type = 'pending';
        } else {
            feedback.textContent = unit.feedbackMessage || '';
            feedback.dataset.type = unit.feedbackType || '';
        }
    }

    function mergeUnit(raw, preserveInterfaceState) {
        const normalized = normalizeUnit(raw);
        if (!normalized.key) return null;

        let unit = units.get(normalized.key);
        if (!unit) {
            unit = Object.assign(normalized, {
                draftTemperature: null,
                pendingKind: null,
                feedbackType: '',
                feedbackMessage: '',
                feedbackRevision: 0
            });
            units.set(unit.key, unit);
        } else {
            const interfaceState = preserveInterfaceState ? {
                draftTemperature: unit.draftTemperature,
                pendingKind: unit.pendingKind,
                feedbackType: unit.feedbackType,
                feedbackMessage: unit.feedbackMessage,
                feedbackRevision: unit.feedbackRevision
            } : null;
            Object.assign(unit, normalized);
            if (interfaceState) Object.assign(unit, interfaceState);
        }

        renderUnit(unit);
        return unit;
    }

    function renderEmptyState(message) {
        grid.replaceChildren();
        const empty = document.createElement('div');
        empty.className = 'glass-panel climate-empty-state';

        const title = document.createElement('h2');
        title.textContent = 'Climate controls are unavailable';
        const detail = document.createElement('p');
        detail.textContent = message;
        const retry = document.createElement('button');
        retry.className = 'climate-refresh-button';
        retry.type = 'button';
        retry.textContent = 'Try again';
        retry.addEventListener('click', function () { loadClimates(); });

        empty.append(title, detail, retry);
        grid.appendChild(empty);
    }

    function updateSyncTime() {
        const now = new Date();
        syncTime.textContent = 'Synced ' + now.toLocaleTimeString([], {
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        }) + ' · refreshes every 30s';
    }

    async function loadClimates(options) {
        const settings = Object.assign({ silent: false }, options || {});
        if (loading) return;
        loading = true;
        refreshButton.disabled = true;
        refreshButton.classList.add('is-loading');
        app.setAttribute('aria-busy', 'true');

        if (!settings.silent && cards.size === 0) {
            syncTime.textContent = 'Connecting to Home Assistant…';
            setPageStatus('', '');
        }

        try {
            const payload = await requestJson('/api/climate');
            updateCsrfToken(payload.csrf_token);
            const climates = Array.isArray(payload.climates)
                ? payload.climates
                : (Array.isArray(payload.units) ? payload.units : []);

            if (climates.length === 0) {
                throw new ClimateApiError('No configured air conditioners were returned.', 502);
            }

            if (grid.querySelector('[data-loading="true"]') || grid.querySelector('.climate-empty-state')) {
                grid.replaceChildren();
            }

            const receivedKeys = new Set();
            climates.forEach(function (raw) {
                const unit = mergeUnit(raw, true);
                if (!unit) return;
                receivedKeys.add(unit.key);
                grid.appendChild(cards.get(unit.key));
            });

            Array.from(units.keys()).forEach(function (key) {
                if (receivedKeys.has(key)) return;
                const timer = temperatureTimers.get(key);
                if (timer) window.clearTimeout(timer);
                temperatureTimers.delete(key);
                const card = cards.get(key);
                if (card) card.remove();
                cards.delete(key);
                units.delete(key);
            });

            lastLoadedAt = Date.now();
            updateSyncTime();
            setPageStatus('', '');
        } catch (error) {
            const message = error instanceof ClimateApiError
                ? error.message
                : 'The climate service cannot be reached right now.';
            if (cards.size === 0) {
                renderEmptyState(message);
                syncTime.textContent = 'Home Assistant connection failed';
            } else {
                setPageStatus('error', message + ' Existing cards may show stale Home Assistant state.');
                syncTime.textContent = 'Refresh failed · showing last known HA state';
            }
        } finally {
            loading = false;
            refreshButton.disabled = false;
            refreshButton.classList.remove('is-loading');
            app.setAttribute('aria-busy', 'false');
        }
    }

    async function performAction(unit, action, body, pendingMessage, successMessage) {
        const timer = temperatureTimers.get(unit.key);
        if (timer) {
            window.clearTimeout(timer);
            temperatureTimers.delete(unit.key);
        }

        unit.pendingKind = action;
        setFeedback(unit, 'pending', pendingMessage);
        renderUnit(unit);

        try {
            const payload = await requestJson(
                '/api/climate/' + encodeURIComponent(unit.key) + '/' + action,
                { method: 'POST', body: JSON.stringify(body) }
            );

            if (payload.climate) {
                const normalized = normalizeUnit(payload.climate);
                Object.assign(unit, normalized);
            }
            unit.pendingKind = null;
            unit.draftTemperature = null;
            setFeedback(unit, 'success', successMessage, 5000);
            renderUnit(unit);

            // Reconcile the complete grid with Home Assistant after each accepted command.
            loadClimates({ silent: true });
        } catch (error) {
            unit.pendingKind = null;
            unit.draftTemperature = null;
            const message = error instanceof ClimateApiError
                ? error.message
                : 'The command could not be sent. Please try again.';
            setFeedback(unit, 'error', message);
            renderUnit(unit);
        }
    }

    function queueTemperature(unit, direction) {
        if (!unit.available || !unit.isOn) return;
        const current = Number.isFinite(unit.draftTemperature) ? unit.draftTemperature : unit.temperature;
        if (!Number.isFinite(current)) return;

        const next = clamp(
            Math.round((current + (direction * unit.temperatureStep)) * 10) / 10,
            unit.minTemperature,
            unit.maxTemperature
        );
        if (next === current) return;

        unit.draftTemperature = next;
        unit.pendingKind = 'temperature-queued';
        setFeedback(unit, 'pending', 'Targeting ' + formatTemperature(next) + ' °C…');
        renderUnit(unit);

        const existingTimer = temperatureTimers.get(unit.key);
        if (existingTimer) window.clearTimeout(existingTimer);
        temperatureTimers.set(unit.key, window.setTimeout(function () {
            temperatureTimers.delete(unit.key);
            const target = unit.draftTemperature;
            performAction(
                unit,
                'temperature',
                { temperature: target },
                'Setting ' + formatTemperature(target) + ' °C…',
                formatTemperature(target) + ' °C command sent'
            );
        }, 450));
    }

    grid.addEventListener('click', function (event) {
        const button = event.target.closest('button[data-action]');
        if (!button || button.disabled) return;
        const card = button.closest('.climate-card');
        if (!card) return;
        const unit = units.get(card.dataset.key);
        if (!unit) return;

        const action = button.dataset.action;
        if (action === 'power') {
            const turningOn = !unit.isOn;
            performAction(
                unit,
                'power',
                { power: turningOn ? 'on' : 'off' },
                turningOn ? 'Turning on in cooling mode…' : 'Turning off…',
                turningOn ? 'On command sent' : 'Off command sent'
            );
        } else if (action === 'temperature-down') {
            queueTemperature(unit, -1);
        } else if (action === 'temperature-up') {
            queueTemperature(unit, 1);
        } else if (action === 'fan') {
            const mode = button.dataset.fanMode;
            performAction(
                unit,
                'fan',
                { fan_mode: mode },
                'Setting fan to ' + fanLabel(mode) + '…',
                fanLabel(mode) + ' fan command sent'
            );
        }
    });

    refreshButton.addEventListener('click', function () {
        loadClimates();
    });

    document.addEventListener('visibilitychange', function () {
        if (!document.hidden && Date.now() - lastLoadedAt > refreshInterval) {
            loadClimates({ silent: true });
        }
    });

    window.setInterval(function () {
        const commandInProgress = Array.from(units.values()).some(function (unit) {
            return Boolean(unit.pendingKind);
        });
        if (!document.hidden && !commandInProgress) {
            loadClimates({ silent: true });
        }
    }, refreshInterval);

    loadClimates();
}());
