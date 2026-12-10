package securevault.serverproxy.server;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocket;
import securevault.serverproxy.configuracion.ConfiguracionServidor;
import securevault.serverproxy.seguridad.AutenticacionLlaveCompartida;
import securevault.serverproxy.seguridad.ConfiguracionTLS;
import securevault.serverproxy.seguridad.ControlMensajesRepetidos;
import securevault.serverproxy.server.correo.ConfiguracionCorreo;
import securevault.serverproxy.server.correo.ServicioCorreo;
import securevault.serverproxy.server.correo.ServicioCorreoJavaMail;
import securevault.serverproxy.server.seguridad.JwtUtil;
import securevault.serverproxy.server.servicios.ServicioAutenticacion;
import securevault.serverproxy.server.servicios.ServicioAutorizacion;
import securevault.serverproxy.server.servicios.ServicioMFA;

public final class Server {

    private static final Logger LOGGER = Logger.getLogger(Server.class.getName());

    private static final String PROTOCOLO_TLS = "TLSv1.2";
    private static final int BACKLOG = 10;

    private Server() {
    }

    public static void main(String[] args) {

        try {
            iniciarServidor();

        } catch (ExceptionInInitializerError ex) {
            LOGGER.severe(
                    "No fue posible cargar la configuración del servidor.");
            System.exit(1);

        } catch (IllegalStateException | IllegalArgumentException ex) {
            LOGGER.severe(
                    "La configuración del servidor es inválida.");
            System.exit(1);

        } catch (GeneralSecurityException ex) {
            LOGGER.severe(
                    "No fue posible inicializar los componentes de seguridad.");
            System.exit(1);

        } catch (IOException ex) {
            LOGGER.severe(
                    "No fue posible acceder a los recursos o mantener "
                    + "la comunicación del servidor.");
            System.exit(1);

        } catch (SecurityException ex) {
            LOGGER.severe(
                    "El servidor no cuenta con los permisos necesarios.");
            System.exit(1);
        }
    }

    private static void iniciarServidor()
            throws IOException, GeneralSecurityException {

        SSLContext contextoTLS = ConfiguracionTLS.crearContextoTLSServidor();

        AutenticacionLlaveCompartida autenticacion =
                new AutenticacionLlaveCompartida(
                        ConfiguracionServidor.getAccessKeyId());

        ControlMensajesRepetidos controlMensajes =
                new ControlMensajesRepetidos();

        ConfiguracionCorreo configuracionCorreo = ConfiguracionCorreo.cargar();

        ServicioCorreo servicioCorreo = new ServicioCorreoJavaMail(configuracionCorreo);

        ServicioAutenticacion servicioAutenticacion = new ServicioAutenticacion();

        ServicioMFA servicioMFA = new ServicioMFA(servicioCorreo);

        JwtUtil jwtUtil = new JwtUtil();

        ServicioAutorizacion servicioAutorizacion = new ServicioAutorizacion(jwtUtil);

        ManejadorProxy manejador = new ManejadorProxy(
                autenticacion,
                controlMensajes,
                servicioAutenticacion,
                servicioMFA,
                jwtUtil,
                servicioAutorizacion);

        try (SSLServerSocket socketServidor = crearSocketEscuchaTLS(contextoTLS)) {
            LOGGER.info(
                    "Servidor central disponible para recibir conexiones.");

            while (true) {
                SSLSocket socketProxy = (SSLSocket) socketServidor.accept();
                manejador.atenderProxy(socketProxy);
            }
        }
    }

    private static SSLServerSocket crearSocketEscuchaTLS(
            SSLContext contextoTLS) throws IOException {

        SSLServerSocketFactory fabricaSockets =
                contextoTLS.getServerSocketFactory();

        SSLServerSocket socketServidor =
                (SSLServerSocket) fabricaSockets.createServerSocket();

        try {

            socketServidor.setEnabledProtocols(new String[]{PROTOCOLO_TLS});
            socketServidor.setUseClientMode(false);
            socketServidor.setWantClientAuth(false);
            socketServidor.setNeedClientAuth(false);

            InetSocketAddress direccion = new InetSocketAddress(
                    ConfiguracionServidor.getHostServidor(),
                    ConfiguracionServidor.getPuertoServidor());

            socketServidor.bind(direccion, BACKLOG);

            return socketServidor;

        } catch (IOException | RuntimeException ex) {
            try {
                socketServidor.close();
            } catch (IOException exCierre) {
                ex.addSuppressed(exCierre);
            }

            throw ex;
        }
    }
}
