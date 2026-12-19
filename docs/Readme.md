# Deskflow

Deskflow is a free and open source keyboard and mouse sharing app. Use the keyboard, mouse, or trackpad of one computer to control nearby computers, and work seamlessly between them.

[Homepage](https://deskflow.org) [Code](https://github.com/deskflow/deskflo)

## Using the GTK interface

On Linux and BSD you can [build Deskflow with GTK 4](dev/build.md#gtk-on-linux-and-bsd). On Linux, the [Network Setup wizard](LinuxNetwork.md) opens on first launch. Install the complete package and run the wizard on both computers, then quit and reopen Deskflow. Each new sharing session requires [system approval to use the local identity](LinuxHardening.md).

1. Choose **Server** on the computer with the keyboard and mouse. Open **Screen layout**, choose an empty position beside this computer and enter the client's exact Deskflow name. Save the layout and select **Start Sharing**.
2. Choose **Client** on the other computer. Enter the server address and select **Connect**.
3. Check both fingerprints on the two computers. Enter the verification code from the other computer and choose which permissions to grant. Clipboard sharing also needs to be enabled in the server preferences.
4. Move the pointer across the shared edge. To change permissions or forget a computer, open **Identity and pairings**.

Use **Ctrl+L** for the connection log and **Ctrl+,** for preferences. Closing the window stops sharing by default. On desktops with a session bus you can enable **Keep sharing when the window closes**. Launch Deskflow again to restore the window, or choose **Quit** to stop sharing.

## Getting help online

 - View the [wiki](https://github.com/deskflow/deskflow/wiki) Online resource

### Chat with us
 - Main discussion on Matrix: [`#deskflow:matrix.org`](https://matrix.to/#/#deskflow:matrix.org) ([Matrix clients](https://matrix.org/ecosystem/clients/))
 - Discussion also happens on IRC: `#deskflow` or `#deskflow-dev` on [Libera Chat](https://libera.chat/)
 - Start a [new discussion](https://github.com/deskflow/deskflow/discussions) on our GitHub project.

## Reporting security issues

Check [Security](Security.md) to find out how to report security issues.
