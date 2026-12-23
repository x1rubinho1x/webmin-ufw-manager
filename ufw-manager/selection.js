(() => {
    const tag = "ufw-rule-selection";
    if (customElements.get(tag)) return;

    class RuleSelection extends HTMLElement {
        connectedCallback() {
            requestAnimationFrame(() => {
                const form = this.querySelector("#ufw-bulk-delete");
                if (this.isConnected && form && !this.ready) this.bind(form);
            });
        }

        bind(form) {
            this.ready = true;
            const all = form.querySelector("[data-select-visible]");
            const count = form.querySelector("[data-selection-count]");
            const review = form.querySelector('[type="submit"]');
            const boxes = Array.from(this.querySelectorAll('input[type="checkbox"][form="ufw-bulk-delete"]'));
            // Some themes serialise only inputs physically inside a form.
            // Mirror selected rows into the toolbar, keeping native form association as the no-JS fallback.
            form.querySelectorAll("[data-selection-value]").forEach(input => input.remove());
            const values = boxes.map(box => {
                const value = document.createElement("input");
                value.type = "hidden";
                value.value = "1";
                value.name = box.name || box.dataset.selectionKey;
                value.dataset.selectionValue = "";
                box.dataset.selectionKey = value.name;
                box.removeAttribute("name");
                form.append(value);
                return value;
            });
            function sync() {
                let selected = 0;
                boxes.forEach((box, i) => {
                    values[i].disabled = !box.checked;
                    if (box.checked) selected++;
                });
                all.checked = selected > 0 && selected === boxes.length;
                all.indeterminate = selected > 0 && selected < boxes.length;
                review.disabled = selected === 0;
                count.textContent = count.dataset.selectionCount.replace(/\$1/g, () => String(selected));
            }
            boxes.forEach(box => box.addEventListener("change", sync));
            all.addEventListener("change", () => {
                boxes.forEach(box => { box.checked = all.checked; });
                sync();
            });
            form.addEventListener("submit", sync);
            form.querySelector("[data-select-group]").hidden = !boxes.length;
            sync();
        }
    }
    customElements.define(tag, RuleSelection);
})();
