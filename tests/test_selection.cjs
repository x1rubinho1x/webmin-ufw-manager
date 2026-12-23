const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

class Element {
    constructor() {
        this.dataset = {};
        this.events = {};
        this.checked = false;
    }
    removeAttribute(name) { delete this[name]; }
    addEventListener(event, fn) { this.events[event] = fn; }
}
let Selection;
vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), {
    HTMLElement: Element,
    customElements: {get: () => Selection, define: (_, ctor) => { Selection = ctor; }},
    document: {createElement: () => new Element()},
    requestAnimationFrame: fn => fn()
});

function mount(keys) {
    const component = new Selection(), form = new Element(), all = new Element();
    const review = new Element(), count = new Element(), values = [];
    const boxes = keys.map(key => Object.assign(new Element(), {name: "sel_" + key}));
    all.parentElement = new Element();
    count.dataset.selectionCount = "Selected: $1";
    form.querySelector = s => ({"[data-select-visible]": all, "[data-selection-count]": count,
                                 '[type="submit"]': review, '[data-select-group]': all.parentElement})[s];
    form.querySelectorAll = () => [];
    form.append = input => values.push(input);
    component.querySelector = () => form;
    component.querySelectorAll = () => boxes;
    component.isConnected = true;
    component.connectedCallback();
    component.connectedCallback();
    const submitted = () => values.filter(v => !v.disabled).map(v => [v.name, v.value]);
    return {form, all, review, count, boxes, submitted};
}
const state = mount(["a", "b", "c"]);
assert.equal(state.review.disabled, true);
state.boxes[1].checked = true;
state.boxes[1].events.change();
assert.equal(state.all.indeterminate, true);
assert.equal(state.count.textContent, "Selected: 1");
assert.deepEqual(state.submitted(), [["sel_b", "1"]]);
state.all.checked = true;
state.all.events.change();
state.form.events.submit();
assert.equal(state.all.indeterminate, false);
assert.equal(state.count.textContent, "Selected: 3");
assert.deepEqual(state.submitted(), [["sel_a","1"],["sel_b","1"],["sel_c","1"]]);
state.all.checked = false;
state.all.events.change();
assert.deepEqual(state.submitted(), []);
assert.equal(state.review.disabled, true);
assert.deepEqual(mount(["b"]).submitted(), []);
assert.equal(mount([]).all.parentElement.hidden, true);
console.log("Batch controls passed: individual selection, filtered select-all, clear, count and submission.");
