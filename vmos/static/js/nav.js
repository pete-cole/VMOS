export const go = (route) => { location.hash = "#/" + route; };
export const here = () => (location.hash.replace(/^#\/?/, "") || "home").split("?")[0];
