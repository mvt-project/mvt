# Check a Wear OS Device

Wear OS watches run Android, so MVT analyzes an acquisition from a watch with
the same Android modules it uses for a phone. There is no watch-specific
command: acquire the data with [AndroidQF](https://github.com/mvt-project/androidqf),
then run `mvt-android check-androidqf` on the result.

When the acquisition's `getprop.txt` declares the `watch` form factor in
`ro.build.characteristics`, MVT identifies the device as an Android watch.
This property alone cannot confirm that the watch runs Wear OS.

## Connect the watch over ADB

AndroidQF needs the watch reachable over the [Android Debug Bridge
(adb)](https://developer.android.com/training/wearables/get-started/debugging).
Wear OS supports ADB over Wi-Fi, and over USB on watches whose charging cradle
exposes a data connection. Debugging over Bluetooth is no longer supported as
of Wear OS 3.

1. On the watch, enable developer options by opening **Settings > System >
   About** and tapping the build number seven times.
2. In **Settings > Developer options**, enable **ADB debugging** and
   **Wireless debugging**.
3. Make sure the watch and the computer running AndroidQF are on the same
   Wi-Fi network.
4. Pair the computer with the watch (only needed once): on the watch open
   **Wireless debugging > Pair new device** and note the pairing code, IP
   address and port, then run:

    ```bash
    adb pair <ip-address>:<pairing-port>
    ```

5. Connect to the watch: take the IP address and port shown under **Wireless
   debugging** (the connection port is usually different from the pairing
   port) and run:

    ```bash
    adb connect <ip-address>:<connection-port>
    adb devices
    ```

The watch should now appear in the device list, as `adb devices` shows on a
phone. See the [official Wear OS debugging
instructions](https://developer.android.com/training/wearables/get-started/debug-wifi)
for the detailed steps and troubleshooting tips.

## Acquire and check the watch

Run AndroidQF as you would for a phone, selecting the watch with `-serial` if
more than one device is connected:

```bash
androidqf -serial <ip-address>:<connection-port>
```

Then analyze the acquisition:

```bash
mvt-android check-androidqf /path/to/androidqf-output
```

## What to expect from a watch acquisition

- **Available artifacts vary by model, connectivity and Android version.**
  Some watches support cellular calls and messaging. SMS and MMS backups
  may still be empty or unavailable, and some `dumpsys` services found on
  phones may be absent.
- **Missing optional files are skipped.** When the acquisition has no
  `backup.ab` or no `bugreport.zip`, MVT skips the modules that need them and
  keeps checking the rest of the data.
- **Watch-specific packages are analyzed like any other app.** Watch faces,
  companion services and complication providers appear in `packages.json` and
  are checked with the usual package heuristics and indicators.
