// Thumbnail helper for the toy shop API. A test fixture for Araxy; it is read, never run.
const { exec } = require("child_process");

function makeThumb(name, done) {
  exec("convert uploads/" + name + " -resize 64x64 thumbs/" + name, done);
}

module.exports = { makeThumb };
