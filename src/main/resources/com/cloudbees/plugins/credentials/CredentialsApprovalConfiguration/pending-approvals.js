document.addEventListener("click", function (event) {
  var button = event.target.closest(".credentials-approval-action");
  if (!button) {
    return;
  }
  event.preventDefault();
  var params = new URLSearchParams();
  params.set("provider", button.dataset.provider || "");
  params.set("storeContext", button.dataset.storeContext || "");
  params.set("credentialId", button.dataset.credentialId || "");
  params.set("itemFullName", button.dataset.itemFullName || "");
  fetch(button.dataset.actionUrl, {
    method: "POST",
    headers: crumb.wrap({
      "Content-Type": "application/x-www-form-urlencoded",
    }),
    body: params.toString(),
  }).then(function (response) {
    if (response.ok) {
      window.location.reload();
    }
  });
});
