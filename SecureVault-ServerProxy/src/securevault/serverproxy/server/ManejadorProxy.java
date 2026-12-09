package securevault.serverproxy.server;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.util.logging.Logger;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import securevault.serverproxy.comunicacion.ComunicacionTramas;
import securevault.serverproxy.comunicacion.MensajeAutenticado;
import securevault.serverproxy.comunicacion.Respuesta;
import securevault.serverproxy.comunicacion.Solicitud;
import securevault.serverproxy.comunicacion.ValidadorMensajes;
import securevault.serverproxy.configuracion.ConfiguracionServidor;
import securevault.serverproxy.seguridad.AutenticacionLlaveCompartida;
import securevault.serverproxy.seguridad.ControlMensajesRepetidos;

public final class ManejadorProxy {

    private static final Logger LOGGER =
            Logger.getLogger(ManejadorProxy.class.getName());

    private final AutenticacionLlaveCompartida autenticacion;
    private final ControlMensajesRepetidos controlMensajes;
    private final Gson gson;

    public ManejadorProxy(
            AutenticacionLlaveCompartida autenticacion,
            ControlMensajesRepetidos controlMensajes) {

        if (autenticacion == null || controlMensajes == null) {

            throw new IllegalArgumentException(
                    "Los componentes de seguridad son obligatorios.");
        }

        this.autenticacion = autenticacion;
        this.controlMensajes = controlMensajes;
        this.gson = new GsonBuilder().serializeNulls().create();
    }

    public void atenderProxy(SSLSocket socket) {

        if (socket == null) {

            throw new IllegalArgumentException(
                    "El socket es obligatorio.");
        }

        try (SSLSocket conexion = socket) {

            conexion.setSoTimeout(
                    ConfiguracionServidor.getTiempoLectura());

            conexion.startHandshake();

            String trama = ComunicacionTramas.recibirTrama(
                    conexion,
                    ConfiguracionServidor.getLimiteTrama(),
                    ConfiguracionServidor.getTiempoLectura(),
                    ConfiguracionServidor.getPlazoMaximoTrama());

            MensajeAutenticado mensaje =
                    ValidadorMensajes.interpretarMensajeAutenticado(
                            trama);

            if (!autenticacion.verificarAutenticidadMensaje(
                    mensaje,
                    AutenticacionLlaveCompartida.PROXY_SERVIDOR)) {

                LOGGER.warning(
                        "Se recibió un mensaje no autenticado.");

                return;
            }

            if (!controlMensajes.validarYRegistrarMensaje(
                    mensaje.getIdentificadorMensaje(),
                    mensaje.getFechaGeneracion())) {

                LOGGER.warning(
                        "Mensaje rechazado por el control de vigencia "
                        + "o repetición.");

                return;
            }

            Solicitud solicitud =
                    ValidadorMensajes.interpretarSolicitud(
                            mensaje.getContenido());

            Respuesta respuesta = procesarSolicitud(solicitud);

            enviarRespuestaAutenticada(conexion, respuesta);

        } catch (SocketTimeoutException ex) {

            LOGGER.warning(
                    "Se agotó el tiempo de espera de la conexión.");

        } catch (EOFException ex) {

            LOGGER.warning(
                    "La conexión terminó antes de completar la comunicación.");

        } catch (SSLException ex) {

            LOGGER.warning(
                    "Ocurrió un fallo durante la comunicación TLS.");

        } catch (JsonParseException ex) {

            LOGGER.warning(
                    "Se recibió un mensaje con una estructura JSON inválida.");

        } catch (GeneralSecurityException ex) {

            LOGGER.severe(
                    "No fue posible completar el procesamiento criptográfico.");

        } catch (IOException ex) {

            LOGGER.warning(
                    "Ocurrió un error durante la comunicación con el proxy.");

        } catch (IllegalArgumentException | IllegalStateException ex) {

            LOGGER.severe(
                    "Ocurrió un error interno durante el procesamiento.");
        }
    }

    private Respuesta procesarSolicitud(Solicitud solicitud) {

        switch (solicitud.getOperacion()) {

            case PING:

                return new Respuesta(
                        solicitud.getIdSolicitud(),
                        true,
                        "OK",
                        "Servidor disponible.",
                        new JsonObject());

            default:

                return new Respuesta(
                        solicitud.getIdSolicitud(),
                        false,
                        "OPERACION_NO_SOPORTADA",
                        "La operación solicitada no está disponible.",
                        null);
        }
    }

    private void enviarRespuestaAutenticada(
            SSLSocket socket, Respuesta respuesta)
            throws IOException, GeneralSecurityException {

        String contenido = gson.toJson(respuesta);

        MensajeAutenticado mensajeRespuesta =
                autenticacion.crearMensajeAutenticado(
                        contenido,
                        AutenticacionLlaveCompartida.SERVIDOR_PROXY);

        String tramaRespuesta = gson.toJson(mensajeRespuesta);

        DataOutputStream salida =
                new DataOutputStream(socket.getOutputStream());

        ComunicacionTramas.enviarTrama(
                salida,
                tramaRespuesta,
                ConfiguracionServidor.getLimiteTrama());
    }
}