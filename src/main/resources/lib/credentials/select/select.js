/*
 * The MIT License
 *
 * Copyright (c) 2013-2016, CloudBees, Inc., Stephen Connolly.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
window.credentials = window.credentials || {'dialog': null, 'body': null};

function showBackButtonInDialog() {
    const dialog = document.querySelector(".jenkins-dialog");
    // Remove the latter selector after baseline is higher than https://github.com/jenkinsci/jenkins/pull/26033
    const title = dialog.querySelector(".jenkins-dialog__title > span") || dialog.querySelector(".jenkins-dialog__title");
    const backButton = document.createElement("button");
    backButton.classList.add("jenkins-button");
    backButton.classList.add("jenkins-dialog__back-button");
    backButton.ariaLabel = "Back";
    backButton.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><path fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="48" d="M328 112L184 256l144 144"/></svg>`;
    title.style.transition = "var(--standard-transition)";
    title.style.marginLeft = "2.75rem";
    dialog.appendChild(backButton);

    backButton.addEventListener("click", () => {
        dialog.querySelector(".jenkins-dialog__contents form:first-of-type").classList.remove("jenkins-hidden");
        dialog.querySelector(".jenkins-dialog__contents form:last-of-type").remove();
        title.style.marginLeft = "0";
        title.textContent = "Add Credentials";
        backButton.remove();
    })
}

/*
 * Recreate script tags to ensure they are executed, as innerHTML does not execute scripts.
 */
function recreateScripts(form) {
    const scripts = form.getElementsByTagName("script");
    if (scripts.length === 0) {
        Behaviour.applySubtree(form, true);
        return;
    }
    for (let i = 0; i < scripts.length; i++) {
        const script = document.createElement("script");
        if (scripts[i].text) {
            script.text = scripts[i].text;
        } else {
            for (let j = 0; j < scripts[i].attributes.length; j++) {
                if (scripts[i].attributes[j].name in HTMLScriptElement.prototype) {
                    script[scripts[i].attributes[j].name] = scripts[i].attributes[j].value;
                }
            }
        }

        // only attach the load listener to the last script to avoid multiple calls to Behaviour.applySubtree
        if (i === (scripts.length - 1)) {
            script.addEventListener("load", () => {
                setTimeout(() => {
                    Behaviour.applySubtree(form, true);
                    if (form.method.toLowerCase() !== 'get') {
                        form.onsubmit = null; // clear any existing handler
                    }
                }, 50);
            })
        }

        scripts[i].parentNode.replaceChild(script, scripts[i]);
    }
}

function mergeUrlParams(url, params) {
    const base = new URL(url, window.location.href);
    if (params) {
        const newParams = new URLSearchParams(params);
        for (const [key, value] of newParams.entries()) {
            base.searchParams.set(key, value);
        }
    }
    return base.toString();
}

function navigateToNextPage(url, params) {
    const dialog = document.querySelector(".jenkins-dialog .jenkins-dialog__contents");

    const finalUrl = mergeUrlParams(url, params);

    fetch(finalUrl, {
        method: 'GET',
        headers: crumb.wrap({}),
    }).then(rsp => {
        if (rsp.ok) {
            rsp.text().then((responseText) => {
                Array.from(dialog.children)
                    .filter(el => el.tagName === "FORM")
                    .forEach(form => form.classList.add("jenkins-hidden"));

                const newDialog = document.createElement("div");
                newDialog.innerHTML = responseText;

                const form = newDialog.querySelector("form");

                // Resolve relative form action against the fetch URL, not the current page URL,
                // since the dialog HTML is inserted into the current page's DOM
                const formAction = form.getAttribute("action");
                if (formAction && !formAction.startsWith("/") && !formAction.startsWith("http")) {
                    form.action = new URL(formAction, finalUrl).toString();
                }

                // Remove the latter selector after baseline is higher than https://github.com/jenkinsci/jenkins/pull/26033
                const title = document.querySelector(".jenkins-dialog .jenkins-dialog__title > span") || document.querySelector(".jenkins-dialog .jenkins-dialog__title");
                title.textContent = rsp.headers.get("X-Wizard-Title");

                if (form.method.toLowerCase() === 'get') {
                    form.addEventListener("submit", (e) => {
                        e.preventDefault();

                        const form = e.target;
                        const fd = new FormData(form);
                        const params = new URLSearchParams();

                        fd.forEach(function (value, key) {
                            // FormData can include File objects. Query strings cannot.
                            if (value instanceof File) {
                                // choose one:
                                // params.append(key, value.name); // store filename only
                                return; // or skip files entirely
                            }
                            params.append(key, String(value));
                        });

                        const queryString = params.toString(); // "username=alice&password=secret"

                        showBackButtonInDialog();

                        navigateToNextPage(form.action, queryString);
                    })
                } else {
                    window.credentials.form = form
                    form.addEventListener("submit", (e) => {
                        e.preventDefault();
                        window.credentials.dialogSubmit();
                    })
                }

                dialog.appendChild(form)
                recreateScripts(form)
            })
        }
    })
}

window.dialog2 = {
    wizard: (initialUrl, options) => {
        dialog.modal(document.createElement("template"), options);

        navigateToNextPage(initialUrl, '');
    }
};

window.credentials.add = function (initialUrl) {
    window.dialog2.wizard(initialUrl, { title: '', minWidth: 'min(550px, 100vw)', preventCloseOnOutsideClick: true });
    return false;
};

window.credentials.refreshAll = function () {
    document.querySelectorAll('select.credentials-select').forEach(function (e) {
        var deps = [];

        function h() {
            var params = {};
            deps.forEach(function (d) {
                params[d.name] = controlValue(d.control);
            });
            var value = e.value;
            updateListBox(e, e.getAttribute("fillUrl"), {
                parameters: params,
                onSuccess: function () {
                    if (value == "") {
                        // reflect the initial value. if the control depends on several other SELECT.select,
                        // it may take several updates before we get the right items, which is why all these precautions.
                        var v = e.getAttribute("value");
                        if (v) {
                            e.value = v;
                            if (e.value == v) {
                                e.removeAttribute("value");
                            } // we were able to apply our initial value
                        }
                    }

                    var control = e.closest('.credentials-select-control');
                    if (control && control.dataset.unapprovedValue) {
                        ensureUnapprovedCurrentOption(e, control.dataset.unapprovedValue, control.dataset.unapprovedLabel);
                    }
                    // if the update changed the current selection, others listening to this control needs to be notified.
                    if (e.value != value) {
                        fireEvent(e, "change");
                    }
                }
            });
        }

        var v = e.getAttribute("fillDependsOn");
        if (v != null) {
            v.split(" ").forEach(function (name) {
                var c = findNearBy(e, name);
                if (c == null) {
                    if (window.console != null) {
                        console.warn("Unable to find nearby " + name);
                    }
                    return;
                }
                deps.push({name: Path.tail(name), control: c});
            });
        }
        h();
    });
};
window.credentials.addSubmit = function (_) {
    const form = window.credentials.form;
    const shouldRefill = document.getElementById('credentials-dialog-refill')
    window.credentials.submitDialog(form, "Credentials creation failed", function () {
        // when used in `c:select` we don't want a page reload but to instead refill existing select boxes
        if (shouldRefill && shouldRefill.dataset.refill === 'true') {
            window.credentials.refreshAll();
        } else {
            window.location.reload();
        }
    });
};

window.credentials.dialogSubmit = function () {
    const form = window.credentials.form;
    const shouldRefill = document.getElementById('credentials-dialog-refill');
    if (shouldRefill) {
        window.credentials.addSubmit();
    } else {
        window.credentials.submitDialog(form, "Operation failed", function () {
            window.location.reload();
        });
    }
};

window.credentials.submitDialog = function (form, errorMessage, onSuccess) {
    // temporarily attach to DOM (avoid https://github.com/HtmlUnit/htmlunit/issues/740)
    document.body.appendChild(form);
    buildFormTree(form);

    const formAction = form.action;
    fetch(formAction, {
        method: form.method,
        headers: crumb.wrap({"Accept": "application/json"}),
        body: new FormData(form)
    })
        .then(res => res.json())
        .then(result => {
            const notificationType = result.data.notificationType;
            window.notificationBar.show(result.data.message, window.notificationBar[notificationType]);
            const dialog = document.querySelector(".jenkins-dialog");
            dialog.dispatchEvent(new Event("cancel"));
            if (notificationType !== "SUCCESS") {
                return;
            }
            if (result.data.redirectUrl) {
                // Resolve relative redirectUrl against the form action URL
                window.location.href = new URL(result.data.redirectUrl, formAction).toString();
            } else if (window.credentials._pendingRedirect) {
                window.location.href = window.credentials._pendingRedirect;
            } else if (onSuccess) {
                onSuccess();
            }
        })
        .catch((e) => {
            console.error(errorMessage, e);
            window.notificationBar.show(errorMessage, window.notificationBar["ERROR"]);
        })
        .finally(() => {
            window.credentials._pendingRedirect = null;
            form.remove();
        });
};

window.credentials.openDialog = function (url) {
    window.dialog2.wizard(url, { title: '', minWidth: 'min(550px, 100vw)', preventCloseOnOutsideClick: true });
    return false;
};

// Use event delegation for all credentials dialog triggers so that dynamically
// created elements (e.g. dropdown menu items) are handled correctly
//
// Added once only: an AJAX-injected form fragment runs this adjunct again, and a
// second listener turns one click into two dialogs -- the extra one blank, since
// both of them fill the first dialog in the page.
if (!window.credentials._clickDelegationInstalled) {
    window.credentials._clickDelegationInstalled = true;
    document.addEventListener("click", function (event) {
        const trigger = event.target.closest("[data-type^='credentials-']");
        if (!trigger) {
            return;
        }
        const type = trigger.dataset.type;
        if (type === "credentials-add-store-item") {
            window.credentials.add(trigger.dataset.url);
        } else if (type === "credentials-move" || type === "credentials-update"
                || type === "credentials-new-domain" || type === "credentials-configure-domain") {
            window.credentials._pendingRedirect = trigger.dataset.redirect || null;
            window.credentials.openDialog(trigger.dataset.url);
        }
    });
}
function ensureUnapprovedCurrentOption(selectEl, unapprovedValue, unapprovedLabel) {
    if (!selectEl || !unapprovedValue || !unapprovedLabel) {
        return;
    }
    for (var i = 0; i < selectEl.options.length; i++) {
        if (selectEl.options[i].value === unapprovedValue) {
            return;
        }
    }
    var option = new Option(unapprovedLabel, unapprovedValue, false, false);
    if (selectEl.options.length > 0 && selectEl.options[0].value === "") {
        selectEl.add(option, 1);
    } else {
        selectEl.add(option, 0);
    }
    if (selectEl.dataset.credentialsUserChanged !== "true") {
        selectEl.value = unapprovedValue;
        if (selectEl.value === unapprovedValue) {
            selectEl.removeAttribute("value");
        }
    }
}
Behaviour.specify("SELECT.credentials-select", 'credentials-unapproved-select', -200, function (e) {
    var control = e.closest('.credentials-select-control');
    if (!control || !control.dataset.unapprovedValue) {
        return;
    }
    var unapprovedValue = control.dataset.unapprovedValue;
    var unapprovedLabel = control.dataset.unapprovedLabel || unapprovedValue;
    for (var i = 0; i < e.options.length; i++) {
        if (e.options[i].value === unapprovedValue) {
            e.options[i].text = unapprovedLabel;
        }
    }
    if (!e.dataset.credentialsUnapprovedListener) {
        e.dataset.credentialsUnapprovedListener = "true";
        e.addEventListener("change", function () {
            e.dataset.credentialsUserChanged = "true";
        });
        e.addEventListener("filled", function () {
            ensureUnapprovedCurrentOption(e, unapprovedValue, unapprovedLabel);
        });
    }
});
Behaviour.specify("BUTTON.credentials-add", 'credentials-select', 0, function (e) {
    e.addEventListener("click", window.credentials.add);
    e = null; // avoid memory leak
});
Behaviour.specify("DIV.credentials-select-control", 'credentials-select', 100, function (d) {
    var buttons = Array.from(d.querySelectorAll("INPUT.credentials-select-radio-control"));
    var u = (function () {
        for (var i = 0; i < this.length; i++) {
            this[i]();
        }
    }).bind(buttons.map(function (x) {
                return (function () {
                    if (x.checked) {
                        this.classList.add('credentials-select-content-active');
                        this.classList.remove('credentials-select-content-inactive');
                        this.removeAttribute('field-disabled');
                    } else if (this instanceof HTMLElement) {
                        this.classList.add('credentials-select-content-inactive');
                        this.classList.remove('credentials-select-content-active');
                        this.setAttribute('field-disabled', 'true');
                    }
                }).bind(d.querySelector(x.value == 'select'
                                ? "DIV.credentials-select-content-select"
                                : "DIV.credentials-select-content-param"));
            }));
    u();
    for (var i = 0; i < buttons.length; i++) {
        buttons[i].onclick = buttons[i].onchange = u;
    }
    d = null;
    buttons = null;
    u = null;
});
Behaviour.specify("INPUT.credentials-select", 'credentials-select', -100, function (x) {
  x.onchange = x.oninput = x.onkeyup = (function() {
    if (!this.value.startsWith('${')) {
      this.nextElementSibling.style.display = '';
    } else if (this.value=='' || this.value=='${}' || this.value.indexOf('}')!=this.value.length-1) {
      this.nextElementSibling.style.display = '';
    } else {
      this.nextElementSibling.style.display = 'none';
    }
  }).bind(x);
  x.onchange();
});
Behaviour.specify("DIV.include-user-credentials", 'include-user-credentials', 0, function (e) {
    e.querySelector("input[name='includeUser']").onclick = function (evt) {
        var caution = e.querySelector('div.user-credentials-caution');
        caution.hidden = !this.checked;
    };
    // simpler version of f:helpLink using inline help text
    e.querySelector('span.help-btn').onclick = function (evt) {
        var help = e.querySelector('.help');
        help.style.display = help.style.display == "block" ? "" : "block";
        return false;
    };
});
// prevent accidental removal of CSS by moving it to the head (https://issues.jenkins.io/browse/JENKINS-26578)
var style = document.querySelector("body link[href$='credentials/select/select.css']");
style && document.head.appendChild(style);
window.setTimeout(function() {
    // HACK: can be removed once base version of Jenkins has fix of https://issues.jenkins-ci.org/browse/JENKINS-26578
    // need to apply the new behaviours to existing objects
    var controls = document.getElementsByClassName('credentials-select-control');
    var count = controls.length;
    for (var i = 0; i < count; i++) {
        Behaviour.applySubtree(controls[i], true);
    }
},1);

// Enable the "Next" button when a radio button is selected
Behaviour.specify(".jenkins-choice-list__item input[type='radio']", 'choice-radio', 0, function (e) {
    e.addEventListener("change", function () {
        e.closest("form").querySelector("button").disabled = false;
    })
});
