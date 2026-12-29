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
window.credentials = window.credentials || {};

window.credentials.add = function (initialUrl) {
    window.dialog.wizard(initialUrl, { title: '', minWidth: '550px', preventCloseOnOutsideClick: true });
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
window.credentials.showNextPage = function (form) {
    const url = new URL(form.action);
    url.searchParams.set("kind", form.querySelector("input[name='kind']:checked").value);
    window.dialog.nextPage(url.toString());
};

window.credentials.submitDialog = function (form) {
    const dialog = form.closest(".jenkins-dialog");
    const refill = form.querySelector("#credentials-dialog-refill");
    const errorMessage = refill ? "Credentials creation failed" : "Operation failed";

    const json = document.createElement("input");
    json.type = "hidden";
    json.name = "json";
    form.appendChild(json);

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
            dialog.dispatchEvent(new Event("cancel"));
            if (notificationType !== "SUCCESS") {
                return;
            }
            if (result.data.redirectUrl) {
                // Resolve relative redirectUrl against the form action URL
                window.location.href = new URL(result.data.redirectUrl, formAction).toString();
            } else if (window.credentials._pendingRedirect) {
                window.location.href = window.credentials._pendingRedirect;
            } else if (refill?.dataset.refill === "true") {
                // when used in `c:select` we don't want a page reload but to instead refill existing select boxes
                window.credentials.refreshAll();
            } else {
                window.location.reload();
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
            window.credentials.add(trigger.dataset.url);
        }
    });
    document.addEventListener("submit", function (event) {
        if (event.target.id === "credentials-dialog-type-form") {
            event.preventDefault();
            window.credentials.showNextPage(event.target);
        } else if (event.target.id === "credentials-dialog-form") {
            event.preventDefault();
            window.credentials.submitDialog(event.target);
        }
    });
}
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
