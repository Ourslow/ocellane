// SPDX-License-Identifier: AGPL-3.0-or-later
// Polls the installation state and updates the page.
(function () {
  "use strict";
  var log = document.getElementById("log");
  var title = document.getElementById("title");
  var lead = document.getElementById("lead");
  var result = document.getElementById("result");
  var healthBlock = document.getElementById("health-block");
  var health = document.getElementById("health");
  var retry = document.getElementById("retry");
  if (!log) { return; }

  function show(data) {
    if (data.log) {
      var atEnd = log.scrollTop + log.clientHeight >= log.scrollHeight - 20;
      log.textContent = data.log;
      if (atEnd) { log.scrollTop = log.scrollHeight; }
    }
    if (data.state === "done") {
      title.textContent = "La sonde est installée";
      lead.textContent = "Cet assistant se ferme tout seul dans quelques minutes.";
      result.hidden = false;
      result.className = "";
      result.textContent = "Connectez-vous au portail avec le compte admin et le mot de passe choisi : ";
      if (data.portal) {
        var link = document.createElement("a");
        link.href = data.portal;
        link.textContent = data.portal;
        result.appendChild(link);
      }
      if (data.health) { healthBlock.hidden = false; health.textContent = data.health; }
      return true;
    }
    if (data.state === "failed") {
      title.textContent = "L'installation a échoué";
      lead.textContent = "La fin du journal indique la cause. Rien n'est perdu : l'installation peut être relancée.";
      result.hidden = false;
      result.className = "failed";
      result.textContent = "Vérifiez l'accès à Internet de la machine et l'interface choisie, puis relancez.";
      retry.hidden = false;
      return true;
    }
    if (data.state === "idle") { window.location.reload(); return true; }
    return false;
  }

  function poll() {
    fetch("/status", { credentials: "same-origin", cache: "no-store" })
      .then(function (r) { return r.ok ? r.json() : Promise.reject(r.status); })
      .then(function (data) { if (!show(data)) { setTimeout(poll, 3000); } })
      .catch(function () { setTimeout(poll, 5000); });
  }
  poll();
})();
