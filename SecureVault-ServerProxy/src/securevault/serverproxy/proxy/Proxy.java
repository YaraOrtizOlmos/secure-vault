package securevault.serverproxy.proxy;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import securevault.serverproxy.configuracion.ConfiguracionProxy;
import securevault.serverproxy.proxy.seguridad.CifradoHibrido;
import securevault.serverproxy.seguridad.AutenticacionLlaveCompartida;
import securevault.serverproxy.seguridad.ConfiguracionTLS;
import securevault.serverproxy.seguridad.ControlMensajesRepetidos;

public final class Proxy {

    private static final Logger LOGGER =Logger.getLogger(Proxy.class.getName());
    private static final int BACKLOG = 10;

    private Proxy() {
    }

    public static void main(String[] args) {

        try {
            iniciarProxy();
        } catch (ExceptionInInitializerError ex) {
            LOGGER.severe(
                    "No fue posible cargar la configuración del proxy.");
            System.exit(1);
        } catch (IllegalStateException | IllegalArgumentException ex) {
            LOGGER.severe(
                    "La configuración del proxy es inválida.");
            System.exit(1);

        } catch (GeneralSecurityException ex) {
            LOGGER.severe(
                    "No fue posible inicializar los componentes de seguridad.");
            System.exit(1);

        } catch (IOException ex) {
            LOGGER.severe(
                    "No fue posible acceder a los recursos o mantener "
                    + "la comunicación del proxy.");

            System.exit(1);

        } catch (SecurityException ex) {

            LOGGER.severe(
                    "El proxy no cuenta con los permisos necesarios.");

            System.exit(1);
        }
    }

    private static void iniciarProxy()
            throws IOException, GeneralSecurityException {

        LOGGER.info("Inicializando proxy.");

        CifradoHibrido cifradoHibrido = new CifradoHibrido();

        SSLContext contextoTLS =
                ConfiguracionTLS.crearContextoTLSProxy();

        AutenticacionLlaveCompartida autenticacion =
                new AutenticacionLlaveCompartida(
                        ConfiguracionProxy.getAccessKeyId());

        ControlMensajesRepetidos controlMensajes =
                new ControlMensajesRepetidos();

        LimitadorSolicitudes limitadorSolicitudes =
                new LimitadorSolicitudes(
                        ConfiguracionProxy.getLimiteSolicitudesPorSegundo());

        BitacoraProxy bitacora = new BitacoraProxy(
                ConfiguracionProxy.getRutaBitacora(),
                ConfiguracionProxy.getTamanoMaximoBitacora(),
                ConfiguracionProxy.getCantidadArchivosBitacora());

        try {
            ManejadorCliente manejador = new ManejadorCliente(
                    cifradoHibrido,
                    autenticacion,
                    controlMensajes,
                    limitadorSolicitudes,
                    bitacora,
                    contextoTLS);

            try (ServerSocket socketProxy = crearSocketEscucha()) {
                LOGGER.info(
                        "Proxy disponible para recibir conexiones.");

                while (true) {
                    Socket socketCliente = socketProxy.accept();

                    manejador.atenderCliente(socketCliente);
                }
            }

        } finally {
            bitacora.cerrar();
        }
    }

    private static ServerSocket crearSocketEscucha()
            throws IOException {

        ServerSocket socketProxy = new ServerSocket();

        try {
            InetSocketAddress direccion = new InetSocketAddress(
                    ConfiguracionProxy.getHostProxy(),
                    ConfiguracionProxy.getPuertoProxy());

            socketProxy.bind(direccion, BACKLOG);

            return socketProxy;

        } catch (IOException | RuntimeException ex) {

            try {
                socketProxy.close();

            } catch (IOException exCierre) {
                ex.addSuppressed(exCierre);
            }

            throw ex;
        }
    }
}