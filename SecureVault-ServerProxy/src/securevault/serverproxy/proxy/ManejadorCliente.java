package securevault.serverproxy.proxy;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonParseException;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import securevault.serverproxy.comunicacion.ComunicacionTramas;
import securevault.serverproxy.comunicacion.MensajeAutenticado;
import securevault.serverproxy.comunicacion.MensajeCifrado;
import securevault.serverproxy.comunicacion.Respuesta;
import securevault.serverproxy.comunicacion.Solicitud;
import securevault.serverproxy.comunicacion.ValidadorMensajes;
import securevault.serverproxy.configuracion.ConfiguracionProxy;
import securevault.serverproxy.proxy.BitacoraProxy.TipoEvento;
import securevault.serverproxy.proxy.seguridad.CifradoHibrido;
import securevault.serverproxy.seguridad.AutenticacionLlaveCompartida;
import securevault.serverproxy.seguridad.ControlMensajesRepetidos;

public final class ManejadorCliente {

    private static final String PROTOCOLO_TLS = "TLSv1.2";

    private final CifradoHibrido cifradoHibrido;
    private final AutenticacionLlaveCompartida autenticacion;
    private final ControlMensajesRepetidos controlMensajes;
    private final LimitadorSolicitudes limitadorSolicitudes;
    private final BitacoraProxy bitacora;
    private final SSLContext contextoTLS;
    private final Gson gson;

    public ManejadorCliente(
            CifradoHibrido cifradoHibrido,
            AutenticacionLlaveCompartida autenticacion,
            ControlMensajesRepetidos controlMensajes,
            LimitadorSolicitudes limitadorSolicitudes,
            BitacoraProxy bitacora,
            SSLContext contextoTLS) {

        if (cifradoHibrido == null
                || autenticacion == null
                || controlMensajes == null
                || limitadorSolicitudes == null
                || bitacora == null
                || contextoTLS == null) {

            throw new IllegalArgumentException(
                    "Los componentes del proxy son obligatorios.");
        }

        this.cifradoHibrido = cifradoHibrido;
        this.autenticacion = autenticacion;
        this.controlMensajes = controlMensajes;
        this.limitadorSolicitudes = limitadorSolicitudes;
        this.bitacora = bitacora;
        this.contextoTLS = contextoTLS;
        this.gson = new GsonBuilder().serializeNulls().create();
    }

    public void atenderCliente(Socket socket) {

        if (socket == null) {
            throw new IllegalArgumentException("El socket es obligatorio.");
        }

        byte[] llaveAES = null;
        String direccionIp = "IP_NO_DISPONIBLE";

        try (Socket conexion = socket) {
            direccionIp = conexion.getInetAddress().getHostAddress();

            if (!limitadorSolicitudes.permitirSolicitud(direccionIp)) {
                bitacora.registrarEventoSeguridad(
                        TipoEvento.LIMITE_SOLICITUDES,
                        direccionIp);
                return;
            }

            conexion.setSoTimeout(ConfiguracionProxy.getTiempoLectura());

            String trama;

            try {
                trama = ComunicacionTramas.recibirTrama(
                        conexion,
                        ConfiguracionProxy.getLimiteTramaCliente(),
                        ConfiguracionProxy.getTiempoLectura(),
                        ConfiguracionProxy.getPlazoMaximoTrama());

            } catch (SocketTimeoutException ex) {
                bitacora.registrarEventoSeguridad(
                        TipoEvento.TIEMPO_ESPERA_AGOTADO,
                        direccionIp);
                return;

            } catch (IOException ex) {
                bitacora.registrarEventoSeguridad(
                        TipoEvento.TRAMA_INVALIDA,
                        direccionIp);
                return;
            }

            MensajeCifrado mensajeCifrado;

            try {
                mensajeCifrado =
                        ValidadorMensajes.interpretarMensajeCifrado(trama);
            } catch (JsonParseException ex) {
                bitacora.registrarEventoSeguridad(
                        TipoEvento.SOLICITUD_INVALIDA,
                        direccionIp);
                return;
            }

            String contenidoSolicitud;

            try {
                llaveAES = cifradoHibrido.recuperarLlaveAES(
                        mensajeCifrado.getLlaveCifrada());

                contenidoSolicitud =
                        cifradoHibrido.descifrarSolicitud(
                                mensajeCifrado,
                                llaveAES);

            } catch (GeneralSecurityException ex) {

                bitacora.registrarEventoSeguridad(
                        TipoEvento.CIFRADO_INVALIDO,
                        direccionIp);

                return;
            }

            Solicitud solicitud;

            try {
                solicitud = ValidadorMensajes.interpretarSolicitud(contenidoSolicitud);
            } catch (JsonParseException ex) {
                bitacora.registrarEventoSeguridad(
                        TipoEvento.SOLICITUD_INVALIDA,
                        direccionIp);
                return;
            }

            String contenidoRespuesta = obtenerRespuestaServidor(
                    contenidoSolicitud,
                    solicitud.getIdSolicitud(),
                    direccionIp);

            enviarRespuestaCliente(
                    conexion,
                    contenidoRespuesta,
                    llaveAES,
                    mensajeCifrado.getIv());

        } catch (SocketTimeoutException ex) {
            bitacora.registrarEventoSeguridad(
                    TipoEvento.TIEMPO_ESPERA_AGOTADO,
                    direccionIp);
        } catch (IOException ex) {
            bitacora.registrarEventoSeguridad(
                    TipoEvento.ERROR_COMUNICACION,
                    direccionIp);
        } catch (GeneralSecurityException
                | IllegalArgumentException
                | IllegalStateException ex) {
            bitacora.registrarEventoSeguridad(
                    TipoEvento.ERROR_INTERNO,
                    direccionIp);
        } finally {
            if (llaveAES != null) {
                Arrays.fill(llaveAES, (byte) 0);
            }
        }
    }

    private String obtenerRespuestaServidor(
            String contenidoSolicitud,
            String idSolicitud,
            String direccionIp) {

        try {
            String tramaRespuesta = enviarSolicitudAlServidor(
                    contenidoSolicitud,
                    direccionIp);

            if (tramaRespuesta != null) {
                String contenidoRespuesta = verificarRespuestaServidor(
                        tramaRespuesta,
                        idSolicitud,
                        direccionIp);

                if (contenidoRespuesta != null) {
                    return contenidoRespuesta;
                }
            }

        } catch (SocketTimeoutException ex) {
            bitacora.registrarEventoSeguridad(
                    TipoEvento.TIEMPO_ESPERA_AGOTADO,
                    direccionIp);
        } catch (IOException ex) {
            bitacora.registrarEventoSeguridad(
                    TipoEvento.ERROR_COMUNICACION,
                    direccionIp);
        } catch (GeneralSecurityException
                | IllegalArgumentException
                | IllegalStateException ex) {
            bitacora.registrarEventoSeguridad(
                    TipoEvento.ERROR_INTERNO,
                    direccionIp);
        }

        return crearRespuestaError(idSolicitud);
    }

    private String enviarSolicitudAlServidor(
            String contenidoSolicitud,
            String direccionIp)
            throws IOException, GeneralSecurityException {

        String host = ConfiguracionProxy.getHostServidor();

        int puerto = ConfiguracionProxy.getPuertoServidor();

        try (Socket socketTCP = new Socket()) {

            try {
                socketTCP.connect(
                        new InetSocketAddress(host, puerto),
                        ConfiguracionProxy.getTiempoConexion());

            } catch (SocketTimeoutException ex) {
                throw ex;

            } catch (IOException ex) {
                bitacora.registrarEventoSeguridad(
                        TipoEvento.SERVIDOR_NO_DISPONIBLE,
                        direccionIp);
                return null;
            }

            socketTCP.setSoTimeout(ConfiguracionProxy.getTiempoLectura());

            try (SSLSocket socketTLS = (SSLSocket)
                    contextoTLS.getSocketFactory().createSocket(
                            socketTCP,
                            host,
                            puerto,
                            true)) {

                configurarSocketTLS(socketTLS);

                socketTLS.startHandshake();

                verificarVigenciaCertificado(socketTLS);

                MensajeAutenticado mensaje =
                        autenticacion.crearMensajeAutenticado(
                                contenidoSolicitud,
                                AutenticacionLlaveCompartida.PROXY_SERVIDOR);

                String tramaSolicitud = gson.toJson(mensaje);

                DataOutputStream salida =
                        new DataOutputStream(
                                socketTLS.getOutputStream());

                ComunicacionTramas.enviarTrama(
                        salida,
                        tramaSolicitud,
                        ConfiguracionProxy.getLimiteTramaServidor());

                return ComunicacionTramas.recibirTrama(
                        socketTLS,
                        ConfiguracionProxy.getLimiteTramaServidor(),
                        ConfiguracionProxy.getTiempoLectura(),
                        ConfiguracionProxy.getPlazoMaximoTrama());
            }
        }
    }

    private void configurarSocketTLS(SSLSocket socketTLS) throws IOException {

        socketTLS.setUseClientMode(true);
        socketTLS.setEnabledProtocols(new String[]{PROTOCOLO_TLS});
        socketTLS.setSoTimeout(ConfiguracionProxy.getTiempoLectura());

        SSLParameters parametros = socketTLS.getSSLParameters();
        parametros.setEndpointIdentificationAlgorithm("HTTPS");
        socketTLS.setSSLParameters(parametros);
    }

    private void verificarVigenciaCertificado(SSLSocket socketTLS)
            throws IOException {

        Certificate[] certificados = socketTLS.getSession().getPeerCertificates();

        if (certificados.length == 0
                || !(certificados[0] instanceof X509Certificate)) {

            throw new javax.net.ssl.SSLPeerUnverifiedException(
                    "El certificado del servidor es inválido.");
        }

        X509Certificate certificado = (X509Certificate) certificados[0];
 
        try {
            certificado.checkValidity();
        } catch (GeneralSecurityException ex) {
            throw new javax.net.ssl.SSLException(
                    "El certificado del servidor no está vigente.", ex);
        }
    }

    private String verificarRespuestaServidor(
            String tramaRespuesta,
            String idSolicitud,
            String direccionIp)
            throws GeneralSecurityException {

        MensajeAutenticado mensaje;

        try {
            mensaje = ValidadorMensajes.interpretarMensajeAutenticado(
                    tramaRespuesta);

        } catch (JsonParseException ex) {
            bitacora.registrarEventoSeguridad(
                    TipoEvento.RESPUESTA_NO_AUTENTICADA,
                    direccionIp);
            return null;
        }

        if (!autenticacion.verificarAutenticidadMensaje(
                mensaje,
                AutenticacionLlaveCompartida.SERVIDOR_PROXY)) {
            bitacora.registrarEventoSeguridad(
                    TipoEvento.RESPUESTA_NO_AUTENTICADA,
                    direccionIp);
            return null;
        }

        if (!controlMensajes.validarYRegistrarMensaje(
                mensaje.getIdentificadorMensaje(),
                mensaje.getFechaGeneracion())) {
            bitacora.registrarEventoSeguridad(
                    TipoEvento.RESPUESTA_REPETIDA,
                    direccionIp);
            return null;
        }

        Respuesta respuesta;

        try {
            respuesta = ValidadorMensajes.interpretarRespuesta(
                    mensaje.getContenido());

        } catch (JsonParseException ex) {
            bitacora.registrarEventoSeguridad(
                    TipoEvento.ERROR_COMUNICACION,
                    direccionIp);
            return null;
        }

        if (!idSolicitud.equals(respuesta.getIdSolicitud())) {
            bitacora.registrarEventoSeguridad(
                    TipoEvento.ERROR_COMUNICACION,
                    direccionIp);
            return null;
        }

        return mensaje.getContenido();
    }

    private void enviarRespuestaCliente(
            Socket socket,
            String contenidoRespuesta,
            byte[] llaveAES,
            String ivSolicitud)
            throws IOException, GeneralSecurityException {

        MensajeCifrado mensajeRespuesta =
                cifradoHibrido.cifrarRespuesta(
                        contenidoRespuesta,
                        llaveAES,
                        ivSolicitud);

        String tramaRespuesta = gson.toJson(mensajeRespuesta);

        DataOutputStream salida =
                new DataOutputStream(socket.getOutputStream());

        ComunicacionTramas.enviarTrama(
                salida,
                tramaRespuesta,
                ConfiguracionProxy.getLimiteTramaCliente());
    }

    private String crearRespuestaError(String idSolicitud) {
        Respuesta respuesta = new Respuesta(
                idSolicitud,
                false,
                "ERROR_COMUNICACION",
                "No fue posible completar la solicitud.",
                null);

        return gson.toJson(respuesta);
    }
}