(function () {
  var form = document.getElementById("scan-form");
  var field = document.getElementById("payload");
  var statusLine = document.getElementById("camera-status");
  var startButton = document.getElementById("start-camera");
  var sent = false;

  function say(text) {
    statusLine.textContent = text;
  }

  window.addEventListener("error", function (event) {
    say("Script error: " + event.message);
  });

  function describe(err) {
    var name = (err && err.name) ? err.name : "";
    var text = (err && err.message) ? err.message : String(err);
    if (name === "NotAllowedError" || /permission|denied/i.test(text)) {
      return "Camera permission was denied. Click the camera icon in the address bar, choose Allow, then reload the page.";
    }
    if (name === "NotFoundError" || /no camera|requested device not found/i.test(text)) {
      return "No camera was found on this computer.";
    }
    if (name === "NotReadableError" || /could not start video|in use|busy/i.test(text)) {
      return "The camera is busy. Close other apps that use it (Zoom, Teams, Meet) and try again.";
    }
    return "Could not start the camera: " + (name ? name + " - " : "") + text;
  }

  function submitPayload(text) {
    if (sent) { return; }
    sent = true;
    field.value = text;
    form.submit();
  }

  if (typeof Html5Qrcode === "undefined") {
    say("Scanner library: NOT loaded. Use the paste box below.");
  } else if (!window.isSecureContext || !navigator.mediaDevices) {
    say("Scanner library loaded, but this address blocks the camera. Open http://127.0.0.1:5000 or http://localhost:5000.");
  } else {
    say("Scanner ready. Press Start camera.");
  }

  startButton.addEventListener("click", function () {
    if (typeof Html5Qrcode === "undefined") {
      say("The scanner library did not load. Use the paste box below.");
      return;
    }
    if (!window.isSecureContext || !navigator.mediaDevices) {
      say("This address blocks the camera. Open http://127.0.0.1:5000 or http://localhost:5000.");
      return;
    }

    startButton.disabled = true;
    say("Starting the camera. If the browser asks, click Allow...");

    var scanner = new Html5Qrcode("reader", {
      experimentalFeatures: { useBarCodeDetectorIfSupported: true }
    });
    var config = {
      fps: 10,
      qrbox: function (width, height) {
        var side = Math.floor(Math.min(width, height) * 0.9);
        return { width: side, height: side };
      }
    };
    if (typeof Html5QrcodeSupportedFormats !== "undefined") {
      config.formatsToSupport = [Html5QrcodeSupportedFormats.QR_CODE];
    }

    function onDecoded(text) {
      scanner.stop().catch(function () {}).then(function () { submitPayload(text); });
    }
    function started() {
      say("Hold the visitor's QR code steady in the frame, close up, with the screen brightness up.");
    }

    scanner.start({ facingMode: "environment" }, config, onDecoded, function () {})
      .then(started)
      .catch(function (firstError) {
        // A laptop often has only a front camera: try the first camera that exists
        Html5Qrcode.getCameras().then(function (cameras) {
          if (!cameras || !cameras.length) { throw firstError; }
          return scanner.start(cameras[0].id, config, onDecoded, function () {}).then(started);
        }).catch(function (err) {
          say(describe(err));
          startButton.disabled = false;
        });
      });
  });
})();