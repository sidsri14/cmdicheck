const { execFile } = require("child_process");
execFile("ls", [dir], (e, out) => console.log(out));
