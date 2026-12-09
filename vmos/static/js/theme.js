(function () {
  var t = localStorage.getItem("vmos.theme") || "dark";   // one lit window in a dark building: dark unless the user picked light
  document.documentElement.setAttribute("data-theme", t);
})();
