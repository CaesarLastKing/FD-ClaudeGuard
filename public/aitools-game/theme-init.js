/* AI 工具箱首帧同步主题脚本（外置同源，零内联 script，彻底杜绝打开瞬间闪黑） */
(function () {
  var resolved = "dark";
  try {
    var parentTheme =
      window.parent && window.parent !== window && window.parent.document
        ? window.parent.document.documentElement.getAttribute("data-theme")
        : null;
    var params = new URLSearchParams(window.location.search);
    var urlTheme = params.get("theme");
    var saved = window.localStorage.getItem("fd-guard-theme");
    if (parentTheme === "light" || parentTheme === "dark") {
      resolved = parentTheme;
    } else if (urlTheme === "light" || urlTheme === "dark") {
      resolved = urlTheme;
    } else if (saved === "light" || saved === "dark") {
      resolved = saved;
    }
  } catch (e) {
    try {
      var p = new URLSearchParams(window.location.search).get("theme");
      if (p === "light" || p === "dark") resolved = p;
    } catch (_) {}
  }
  window.__FD_INITIAL_THEME = resolved;
  document.documentElement.setAttribute("data-theme", resolved);
})();
