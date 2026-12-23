(() => {
    const tag = "ufw-rules-layout";
    if (customElements.get(tag)) return;
    const min = 96;
    const max = 4096;
    const clamp = value => Math.max(min, Math.min(max, Math.round(value)));

    class RulesLayout extends HTMLElement {
        connectedCallback() {
            // The theme can insert a fresh dashboard into an existing document.
            requestAnimationFrame(() => {
                if (this.isConnected && !this.initialised) this.initialise();
            });
        }

        initialise() {
            const table = this.querySelector("table");
            if (!table?.tHead || !table.rows.length) return;
            this.initialised = true;
            this.querySelectorAll(".ufw-rules-grip").forEach(grip => grip.remove());
            const headers = Array.from(table.tHead.rows[0].cells);
            const columns = Array.from(table.querySelectorAll("colgroup > col"));
            const reset = this.querySelector(".ufw-rules-reset");
            const key = "ufw-manager:column-widths:v1:" + headers.map(h => h.dataset.column).join(",");
            let widths = null;
            const measured = () => headers.map(h => clamp(h.getBoundingClientRect().width));

            const render = values => {
                widths = values;
                table.setAttribute("data-sized", "");
                table.style.setProperty("width", values.reduce((a, b) => a + b, 0) + "px", "important");
                values.forEach((value, i) => {
                    columns[i].style.width = value + "px";
                    grips[i].setAttribute("aria-valuenow", value);
                });
                reset.hidden = false;
            };
            const save = () => {
                try { localStorage.setItem(key, JSON.stringify(widths)); } catch {}
            };
            const grips = headers.map((header, i) => {
                const grip = document.createElement("span");
                grip.className = "ufw-rules-grip";
                grip.tabIndex = 0;
                grip.setAttribute("role", "separator");
                grip.setAttribute("aria-orientation", "vertical");
                grip.setAttribute("aria-label", header.dataset.resizeLabel);
                grip.setAttribute("aria-controls", table.id);
                grip.setAttribute("aria-valuemin", min);
                grip.setAttribute("aria-valuemax", max);
                grip.title = this.dataset.resizeTip;
                header.append(grip);
                let drag = null;
                grip.addEventListener("pointerdown", e => {
                    if (e.button !== 0 || !e.isPrimary || drag) return;
                    e.preventDefault();
                    grip.focus({preventScroll: true});
                    grip.setPointerCapture(e.pointerId);
                    drag = {id: e.pointerId, x: e.clientX, start: widths || measured(), previous: widths};
                    this.setAttribute("data-dragging", "");
                });
                grip.addEventListener("pointermove", e => {
                    if (!drag || e.pointerId !== drag.id) return;
                    const next = drag.start.slice();
                    next[i] = clamp(next[i] + e.clientX - drag.x);
                    render(next);
                });
                const finish = e => {
                    if (!drag || e.pointerId !== drag.id) return;
                    const previous = drag.previous;
                    drag = null;
                    this.removeAttribute("data-dragging");
                    if (e.type === "pointerup") {
                        if (widths) save();
                    } else if (previous) {
                        render(previous);
                    } else {
                        automatic();
                    }
                };
                grip.addEventListener("pointerup", finish);
                grip.addEventListener("pointercancel", finish);
                grip.addEventListener("lostpointercapture", finish);
                grip.addEventListener("keydown", e => {
                    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
                    e.preventDefault();
                    e.stopPropagation();
                    const next = (widths || measured()).slice();
                    const step = e.shiftKey ? 40 : 8;
                    next[i] = clamp(next[i] + (e.key === "ArrowRight" ? step : -step));
                    render(next);
                    save();
                });
                return grip;
            });
            this.setAttribute("data-ready", "");
            const automatic = () => {
                widths = null;
                table.removeAttribute("data-sized");
                table.style.removeProperty("width");
                columns.forEach(col => col.style.removeProperty("width"));
                reset.hidden = true;
                measured().forEach((w, i) => grips[i].setAttribute("aria-valuenow", w));
            };
            reset.addEventListener("click", () => {
                try { localStorage.removeItem(key); } catch {}
                automatic();
                grips[0].focus();
            });
            automatic();
            try {
                const stored = JSON.parse(localStorage.getItem(key));
                if (Array.isArray(stored) && stored.length === headers.length &&
                    stored.every(w => Number.isInteger(w) && w >= min && w <= max)) render(stored);
            } catch {}
        }
    }
    customElements.define(tag, RulesLayout);
})();
