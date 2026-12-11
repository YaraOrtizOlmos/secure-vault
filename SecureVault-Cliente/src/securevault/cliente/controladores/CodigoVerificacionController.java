package securevault.cliente.controladores;

import java.io.IOException;
import java.util.Arrays;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.stage.Stage;
import javafx.util.Duration;
import securevault.cliente.excepciones.CredencialesInvalidasException;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.PreparacionEvaluacionDTO;
import securevault.cliente.modelos.UsuarioDTO;
import securevault.cliente.seguridad.CredencialReadOnce;
import securevault.cliente.servicios.IAutenticacionServicio;
import securevault.cliente.servicios.IOrdenServicio;
import securevault.cliente.servicios.red.CodigosRespuesta;
import securevault.cliente.utilidades.NavegadorVistas;
import securevault.cliente.utilidades.UtilidadesFX;

public class CodigoVerificacionController {

    private static final int LONGITUD_PIN = 6;
    private static final int SEGUNDOS_ESPERA_REENVIO = 60;

    @FXML
    private Label lblPin;
    @FXML
    private Button btnReenviar;
    @FXML
    private Button btnConfirmar;
    @FXML
    private Label lblMensaje;

    // Se almacena en char[] en lugar de String para limpiarlo en memoria (Read-Once)
    private final char[] bufferPin = new char[LONGITUD_PIN];
    private int longitudActual = 0;

    private String idVerificacion;
    private IAutenticacionServicio servicioAutenticacion;
    private IOrdenServicio servicioOrden;
    private String tokenEvaluacion;
    private UsuarioDTO usuarioAutenticado;
    private PreparacionEvaluacionDTO preparacionEvaluacion;
    private boolean verificado = false;

    private Timeline temporizadorReenvio;
    private int segundosRestantes;

    public void configurar(
            String idVerificacion,
            String textoBotonConfirmar,
            IAutenticacionServicio servicioAutenticacion) {

        this.idVerificacion = idVerificacion;
        this.servicioAutenticacion = servicioAutenticacion;
        this.servicioOrden = null;
        this.tokenEvaluacion = null;
        this.usuarioAutenticado = null;
        this.preparacionEvaluacion = null;
        this.verificado = false;
        this.btnConfirmar.setText(textoBotonConfirmar);
        actualizarEtiquetaPin();
        iniciarTemporizadorReenvio();
        configurarLimpiezaAlCerrar();
    }

    public void configurarEvaluacion(
            String idVerificacion,
            String textoBotonConfirmar,
            String tokenAcceso,
            IOrdenServicio servicioOrden) {

        this.idVerificacion = idVerificacion;
        this.tokenEvaluacion = tokenAcceso;
        this.servicioOrden = servicioOrden;
        this.servicioAutenticacion = null;
        this.usuarioAutenticado = null;
        this.preparacionEvaluacion = null;
        this.verificado = false;
        this.btnConfirmar.setText(textoBotonConfirmar);
        actualizarEtiquetaPin();
        iniciarTemporizadorReenvio();
        configurarLimpiezaAlCerrar();
    }

    public UsuarioDTO getUsuarioAutenticado() {
        return usuarioAutenticado;
    }

    public PreparacionEvaluacionDTO getPreparacionEvaluacion() {
        return preparacionEvaluacion;
    }

    public boolean isVerificado() {
        return verificado;
    }

    @FXML
    private void presionarDigito(ActionEvent event) {
        if (longitudActual >= LONGITUD_PIN) {
            return;
        }
        Button boton = (Button) event.getSource();
        bufferPin[longitudActual] = boton.getText().charAt(0);
        longitudActual++;
        lblMensaje.setText("");
        actualizarEtiquetaPin();
    }

    @FXML
    private void borrar(ActionEvent event) {
        if (longitudActual > 0) {
            longitudActual--;
            bufferPin[longitudActual] = '\0';
            actualizarEtiquetaPin();
        }
    }

    @FXML
    private void limpiar(ActionEvent event) {
        limpiarBuffer();
        lblMensaje.setText("");
        actualizarEtiquetaPin();
    }

    @FXML
    private void reenviar(ActionEvent event) {
        if (segundosRestantes > 0) {
            return;
        }

        // Se bloquea antes de enviar para impedir doble clic o rafagas (anti-DoS)
        btnReenviar.setDisable(true);

        try {
            if (servicioOrden != null) {
                idVerificacion = UtilidadesFX.esperar(btnReenviar, () -> servicioOrden.reenviarMfaEvaluacion(
                        idVerificacion, tokenEvaluacion));
            } else {
                idVerificacion = UtilidadesFX.esperar(btnReenviar, () -> servicioAutenticacion.reenviarCodigoMfa(
                        idVerificacion));
            }
            limpiarBuffer();
            actualizarEtiquetaPin();
            btnConfirmar.setDisable(false);

            lblMensaje.setText("Se ha enviado un nuevo código de verificación.");

            iniciarTemporizadorReenvio();
        } catch (ErrorServicioException e) {
            manejarErrorMfa(e);
        } catch (ErrorBaseDatosException e) {
            btnReenviar.setDisable(false);
            
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de base de datos",
                    "No se pudo completar la operación. Error al consultar "
                    + "la base de datos. Intente nuevamente",
                    Alert.AlertType.ERROR);
        } catch (ErrorConexionException e) {
            btnReenviar.setDisable(false);
            
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de conexión",
                    "Error de conexión. Ocurrió un fallo de conexión al "
                    + "servidor. Intente nuevamente",
                    Alert.AlertType.ERROR);
        } catch (Exception ex) {
            btnReenviar.setDisable(false);
            UtilidadesFX.mostrarAlertaSimple("Error de reenvío",
                    "No se pudo completar la operación.", Alert.AlertType.ERROR);
        }
    }

    @FXML
    private void confirmar(ActionEvent event) {
        if (longitudActual < LONGITUD_PIN) {
            lblMensaje.setText(
                    "Ingresa los 6 dígitos del código de verificación.");
            return;
        }

        char[] codigoConsumido = null;
        try (CredencialReadOnce credencialPin =
                new CredencialReadOnce(bufferPin)) {
            limpiarBuffer();
            actualizarEtiquetaPin();
            codigoConsumido = credencialPin.consumirCaracteres();

            final char[] codigoEnvio = codigoConsumido;
            if (servicioOrden != null) {
                preparacionEvaluacion = UtilidadesFX.esperar(btnConfirmar, () -> servicioOrden.confirmarMfaEvaluacion(
                        idVerificacion, codigoEnvio, tokenEvaluacion));
            } else {
                usuarioAutenticado = UtilidadesFX.esperar(btnConfirmar, () -> servicioAutenticacion.verificarCodigoMfa(
                        idVerificacion, codigoEnvio));
            }

            verificado = true;
            cerrarVentana();
        } catch (ErrorServicioException e) {
            manejarErrorMfa(e);
        } catch (CredencialesInvalidasException e) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Código inválido",
                    e.getMessage(),
                    Alert.AlertType.WARNING);
        } catch (ErrorBaseDatosException e) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de base de datos",
                    "No se pudo completar la operación. Error al consultar "
                    + "la base de datos. Intente nuevamente",
                    Alert.AlertType.ERROR);
        } catch (ErrorConexionException e) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de conexión",
                    "Error de conexión. Ocurrió un fallo de conexión al "
                    + "servidor. Intente nuevamente",
                    Alert.AlertType.ERROR);
        } catch (Exception ex) {
            UtilidadesFX.mostrarAlertaSimple("Error de verificación",
                    "No se pudo completar la operación.", Alert.AlertType.ERROR);
        } finally {
            if (codigoConsumido != null) {
                Arrays.fill(codigoConsumido, '\0');
            }
        }
    }

    @FXML
    private void cancelar(ActionEvent event) {
        limpiarBuffer();
        verificado = false;
        usuarioAutenticado = null;
        preparacionEvaluacion = null;
        cerrarVentana();
    }

    private void iniciarTemporizadorReenvio() {
        detenerTemporizador();
        segundosRestantes = SEGUNDOS_ESPERA_REENVIO;
        btnReenviar.setDisable(true);
        actualizarTextoReenviar();

        temporizadorReenvio = new Timeline(new KeyFrame(
                Duration.seconds(1),
                evento -> {
                    segundosRestantes--;
                    if (segundosRestantes <= 0) {
                        segundosRestantes = 0;
                        detenerTemporizador();
                        btnReenviar.setText("Reenviar");
                        btnReenviar.setDisable(false);
                    } else {
                        actualizarTextoReenviar();
                    }
                }));
        temporizadorReenvio.setCycleCount(Timeline.INDEFINITE);
        temporizadorReenvio.play();
    }

    private void actualizarTextoReenviar() {
        int minutos = segundosRestantes / 60;
        int segundos = segundosRestantes % 60;
        btnReenviar.setText(String.format(
                "Reenviar (%02d:%02d)",
                minutos,
                segundos));
    }

    private void detenerTemporizador() {
        if (temporizadorReenvio != null) {
            temporizadorReenvio.stop();
            temporizadorReenvio = null;
        }
    }

    private void configurarLimpiezaAlCerrar() {
        Platform.runLater(() -> {
            if (btnConfirmar.getScene() != null
                    && btnConfirmar.getScene().getWindow() != null) {
                btnConfirmar.getScene().getWindow().setOnHidden(evento -> {
                    detenerTemporizador();
                    limpiarBufferSoloPin();
                });
            }
        });
    }

    private void actualizarEtiquetaPin() {
        StringBuilder mascara = new StringBuilder();
        for (int i = 0; i < LONGITUD_PIN; i++) {
            if (i > 0) {
                mascara.append(' ');
            }
            mascara.append(i < longitudActual ? '*' : '_');
        }
        lblPin.setText(mascara.toString());
    }

    private void limpiarBufferSoloPin() {
        Arrays.fill(bufferPin, '\0');
        longitudActual = 0;
    }

    private void limpiarBuffer() {
        limpiarBufferSoloPin();
        preparacionEvaluacion = null;
    }

    private void cerrarVentana() {
        detenerTemporizador();
        Stage stage = (Stage) btnConfirmar.getScene().getWindow();
        stage.close();
    }

    private void manejarErrorMfa(ErrorServicioException ex) {
        String codigo = ex.getCodigo();
        if (NavegadorVistas.esCodigoTokenInvalido(codigo)) {
            try {
                cerrarVentana();
                NavegadorVistas.cerrarSesionLocalYRegresar();
            } catch (IOException ioEx) {
                UtilidadesFX.mostrarAlertaSimple(
                        "Error de interfaz",
                        "No se pudo regresar a inicio de sesión.",
                        Alert.AlertType.ERROR);
            }
            return;
        }

        if (CodigosRespuesta.CODIGO_INVALIDO.equals(codigo)
                || CodigosRespuesta.CODIGO_EXPIRADO.equals(codigo)) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Verificación MFA",
                    ex.getMessage(),
                    Alert.AlertType.WARNING);
            return;
        }

        if (CodigosRespuesta.LIMITE_INTENTOS_ALCANZADO.equals(codigo)) {
            btnConfirmar.setDisable(true);
            lblMensaje.setText(ex.getMessage());
            return;
        }

        if (CodigosRespuesta.LIMITE_REENVIOS_ALCANZADO.equals(codigo)) {
            btnReenviar.setDisable(true);
            detenerTemporizador();
            lblMensaje.setText(ex.getMessage());
            return;
        }

        if (CodigosRespuesta.REENVIO_NO_DISPONIBLE.equals(codigo)
                || CodigosRespuesta.ERROR_ENVIO_CODIGO.equals(codigo)) {
            btnReenviar.setDisable(false);
            lblMensaje.setText(ex.getMessage());
            return;
        }

        if (CodigosRespuesta.VERIFICACION_INVALIDA.equals(codigo)) {
            verificado = false;
            usuarioAutenticado = null;
            preparacionEvaluacion = null;
            cerrarVentana();
            UtilidadesFX.mostrarAlertaSimple(
                    "Verificación inválida",
                    ex.getMessage(),
                    Alert.AlertType.WARNING);
            return;
        }

        if (segundosRestantes == 0) { btnReenviar.setDisable(false); }
        UtilidadesFX.mostrarAlertaSimple(
                "Error de verificación",
                ex.getMessage(),
                Alert.AlertType.ERROR);
    }
}