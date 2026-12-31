# GPS Spoofing on Veloce Desktop

[فارسی](GPS-Spoofing.fa.md) · [Verification report](GPS-Verification.md)

**Default off.** Under **Settings → General → GPS Spoofing**, turn on **Use VPN exit location**. Connect in **VPN (TUN)** mode. System Proxy and Proxy do not publish fixes. Changing just this switch does not reconnect the VPN.

## What receives a position

- **Websites** in the separate window started by **Open GPS browser**. Install a compatible Chrome, Chromium or Microsoft Edge at its standard location. Wait for confirmation and click **Check location** on the local page. Allow the request and compare the sample with Settings. It may show a real location if emulation fails. The check page sends no data. Use the address bar in that window to visit sites. Website permissions still apply.
- **NMEA clients** configured to receive NMEA 0183 over TCP on the displayed 127.0.0.1 port. Veloce prefers 10110 and falls back to an OS-assigned port. The listener accepts up to eight local readers. No authentication is required. Any local process could read the approximate VPN exit. A reader receives timestamped GGA and RMC sentences about twice per second when the core is responsive. Quality 8 and mode S mark simulation. Clients that reject simulated data may ignore them.
- **GeoClue** on Linux when an administrator explicitly provisions the optional Unix socket below. The presence of a reader does not establish which provider GeoClue selected.

Veloce does not alter Windows Location Service, macOS Core Location, ordinary browser profiles, Safari or physical GNSS hardware. The Windows override API is a [Limited Access Feature](https://learn.microsoft.com/en-us/uwp/api/windows.devices.geolocation.provider.geolocationprovider.setoverrideposition) requiring Microsoft authorization. [Apple's documented test simulation](https://developer.apple.com/documentation/xcode/simulating-location-in-tests) applies to test code. This distribution carries no restricted entitlement or sensor driver.

## Google sign-in

[Google may reject sign-in in a software-controlled browser](https://support.google.com/accounts/answer/7675428?hl=en). Veloce controls the temporary window through the Chromium DevTools protocol to set location.

- To use your account, choose **Google sign-in** under **Settings → General → GPS Spoofing**. Complete sign-in in the system browser. Select **Maps in default browser** and use the same browser profile. Its normal location permissions apply and may expose your actual position.
- For the VPN exit position, choose **Open GPS browser**, then **Open Google Maps**. Use it signed out. A login in another profile does not transfer to this window.

## Google Maps and startup errors

For an old location in your **ordinary browser**, use **Settings → General →
GPS Spoofing → Refresh Maps location**, even with GPS Spoofing off. The local
page requests a fresh browser position and lets you open a new Maps view at
that position. Disconnect the VPN first if you want to restore the real
position. No extension is needed. This cannot erase Google's site data,
reset Maps' blue dot or correct an inaccurate browser/OS location provider.
See the [recovery guide in Persian](Maps-Location-Recovery.fa.md).

1. Wait for confirmation and check a sample in the temporary window. Select **Open Google Maps** there. The link opens in the same tab without coordinates or a referrer. The local check does not contact Google.
2. Select **Your location** on the map and decide whether to allow that site's own request. The initial viewport can differ from a fresh position. The NMEA client counter is independent of browser GPS.
3. If sites stall in regular browsers, try **Settings → Network → Tunnel → Block web QUIC in VPN mode**, wait for the VPN to reconnect and reload the site. This optional setting rejects detected QUIC on UDP 443 entering the TUN, across sites. It lets clients retry with TCP. Turn it off again if it makes no difference. Server reachability, DNS and rendering problems have separate causes.

The local startup page withholds both buttons until confirmation. Veloce uses the current mixed inbound as an HTTP proxy and disables QUIC in the temporary profile. HTTPS uses CONNECT. Routing still follows the configured rules. Before the first confirmation, a failed launch can move to another installed browser. After confirmation, closing the window ends the session. A new click starts a fresh profile. If setup repeatedly fails, record the browser name and version, OS version and exact error in Settings. Leave out coordinates, credentials and VPN profiles.

## Session and privacy

The existing Home lookup queries ipwho.is and, if needed, freeipapi.com through the core's SOCKS5 inbound with remote DNS. Results must have a valid country code and both coordinates in range for GPS. A label-only response can still populate Home. After five failed attempts or a label without coordinates, use **Retry exit lookup**. No coordinates are stored in the vault. Late results cannot populate a replacement tunnel even on the same port. IP-based coordinates are approximate. The browser reports 25 m nominal accuracy so Maps zooms to the exit point; the coordinates themselves remain the approximate IP-exit position. NMEA readers can compute their own accuracy estimates. Switching servers invalidates the old fix immediately, re-runs the exit lookup (with one confirmation re-lookup), and updates the open GPS window and NMEA feed to the new exit without reopening them. Reconnect for a fresh lookup if the public IP changes without a new session.

The browser uses an ephemeral profile, the current mixed proxy and anonymous DevTools pipes. [Chromium geolocation emulation](https://chromedevtools.github.io/devtools-protocol/tot/Emulation/#method-setGeolocationOverride) is acknowledged separately for each regular page. The production client never grants location permission to a website. Managed browsers, sandboxed packages and incompatible versions may refuse the pipe, temporary profile or emulation. Use a standard desktop installation. Sites can use other signals, including IP, account history and Wi-Fi. Location emulation provides no protection from direct routing or other network leaks.

**Save your work before disconnecting.** GPS off, disconnecting, a lost session, a reset or quitting Veloce closes the temporary browser and drops readers. A server switch keeps the window open and moves it to the new exit automatically.

Your main browser and other browsers are outside this override: they only see the VPN exit IP, and sites (especially signed-in Google services) may keep showing a cached or account-based location from before the switch. Veloce cannot clear another browser's cache, site data or account history. If the old city sticks there, hard-reload the page, clear that site's data/cookies, try a private window, or wait for the site's IP-location data to catch up; the temporary GPS window is the one that follows the exit exactly. Hiding Veloce in the tray keeps the session alive. The profile is removed on normal shutdown. If a forced crash leaves files behind, close any leftover temporary browser and remove only its corresponding veloce-gps- directory from your OS temporary folder. Externally saved downloads persist. Avoid navigation, emergency services and other location-critical uses.

## Optional Linux GeoClue input

Only use this on a machine where you administer the location service. This setting can affect other users. Verify that the installed GeoClue supports the [network-nmea nmea-socket option and configuration overrides](https://manpages.ubuntu.com/manpages/noble/man5/geoclue.5.html). Check the actual service group and distribution security policy. No changes are made automatically. The normal TCP and browser features also work without GeoClue.

For a desktop user with numeric UID 1000 and a service running in group geoclue, the administrator can create the following two new files. Substitute the actual values. Preserve existing configuration and avoid overwriting an existing file or NMEA source.

**/etc/tmpfiles.d/veloce-gps.conf**

```text
d /run/veloce-gps-1000 2750 1000 geoclue -
```

**/etc/geoclue/conf.d/90-veloce-gps.conf**

```ini
[network-nmea]
enable=true
nmea-socket=/run/veloce-gps-1000/nmea.sock
```

Apply the tmpfiles entry with `sudo systemd-tmpfiles --create /etc/tmpfiles.d/veloce-gps.conf`. After the directory exists, enable GPS in Veloce, establish a TUN session, then reload GeoClue using the distribution's supported mechanism or restart the machine. Open a location-aware GeoClue client, grant permission and verify the returned position. The daemon may take time to retry. Other providers, authorization or sandbox policy may affect the result. A reported precision smaller than 5 km does not imply a precise fix.

The application checks the directory owner and mode, creates a group-accessible socket and removes its own socket on teardown. An existing socket is never overwritten. For recovery from a crash, confirm Veloce has exited and remove only the stale socket in the dedicated directory. To undo the configuration, disable GPS, remove the two files you created, remove the dedicated directory if empty, and reload GeoClue or reboot. Existing provider preferences remain under administrator control.
