const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

class Element {
    constructor() {
        this.events = {};
        this.attrs = {};
        this.children = [];
        this.dataset = {};
        this.style = {
            setProperty(k, v) { this[k] = v; },
            removeProperty(k) { delete this[k]; },
        };
    }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    removeAttribute(k) { delete this.attrs[k]; }
    append(el) { this.children.push(el); }
    addEventListener(name, fn) { this.events[name] = fn; }
    fire(name, values = {}) {
        this.events[name]({type: name, preventDefault() {}, stopPropagation() {},
            button: 0, isPrimary: true, pointerId: 1, ...values});
    }
    setPointerCapture(id) { this.captured = id; }
    focus() { this.focused = true; }
}

let Layout;
const store = new Map();
vm.runInNewContext(fs.readFileSync(process.argv[2], 'utf8'), {
    HTMLElement: Element,
    customElements: {get: () => Layout, define: (_, ctor) => { Layout = ctor; }},
    document: {createElement: () => new Element()},
    localStorage: {getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, v),
        removeItem: k => store.delete(k)},
    requestAnimationFrame: fn => fn(),
});

function mount(manage = true) {
    const layout = new Layout();
    layout.dataset.resizeTip = "Ajuster";
    const table = new Element();
    const reset = new Element();
    const headers = ['rule', 'service', 'listeners', 'overlap', manage ? 'action' : 'comment'].map(key => {
        const h = new Element();
        h.dataset.column = h.textContent = key;
        h.dataset.resizeLabel = "Largeur " + key;
        h.getBoundingClientRect = () => ({width: 200});
        return h;
    });
    const cols = headers.map(() => new Element());
    table.id = 'ufw-saved-rules';
    table.tHead = {rows: [{cells: headers}]};
    table.rows = table.tHead.rows;
    table.querySelectorAll = () => cols;
    layout.isConnected = true;
    layout.querySelector = sel => sel === 'table' ? table : reset;
    layout.querySelectorAll = () => [];
    layout.connectedCallback();
    layout.connectedCallback();
    assert.ok(headers.every(h => h.children.length === 1));
    return {table, cols, reset, grips: headers.map(h => h.children[0])};
}

const admin = mount();
const last = admin.grips[4];
assert.equal(last.title, "Ajuster");
assert.equal(last.attrs["aria-label"], "Largeur action");
assert.equal(admin.reset.hidden, true);
last.fire('pointerdown', {clientX: 180});
last.fire('pointermove', {clientX: 240});
last.fire('pointerup');
assert.equal(admin.cols[4].style.width, '260px');
assert.equal(admin.cols[0].style.width, '200px');
assert.equal(admin.table.style.width, '1060px');
assert.equal(admin.reset.hidden, false);
const filtered = mount();
assert.equal(filtered.cols[4].style.width, '260px');
assert.equal(mount(false).reset.hidden, true);
const grip = filtered.grips[0];
grip.fire('keydown', {key: 'ArrowLeft', shiftKey: true});
assert.equal(filtered.cols[0].style.width, '160px');
grip.fire('keydown', {key: 'ArrowRight'});
assert.equal(grip.attrs['aria-valuenow'], '168');
grip.fire('pointerdown', {clientX: 0});
grip.fire('pointermove', {clientX: -4000});
assert.equal(filtered.cols[0].style.width, '96px');
grip.fire('pointercancel');
assert.equal(filtered.cols[0].style.width, '168px');
filtered.reset.fire('click');
assert.equal(store.size, 0);
assert.equal(filtered.table.style.width, undefined);
assert.equal(mount().reset.hidden, true);
console.log('Column interactions passed: drag, keyboard, bounds, cancellation, restoration, reset and role separation.');
