package securevault.cliente.controladores;

import java.util.Arrays;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.stage.Stage;
import securevault.cliente.excepciones.CredencialesInvalidasException;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.modelos.UsuarioDTO;
import securevault.cliente.seguridad.CredencialReadOnce;
import securevault.cliente.servicios.IAutenticacionServicio;
import securevault.cliente.utilidades.UtilidadesFX;

public class CodigoVerificacionController {
    
    private static final int LONGITUD_PIN = 6;

    @FXML
    private Label lblPin;
    @FXML
    private Button btnConfirmar;
    @FXML
    private Label lblMensaje;

    // Se almacena en char[] en lugar de String para poder limpiarlo en memoria (Read-Once)
    private final char[] bufferPin = new char[LONGITUD_PIN];
    private int longitudActual = 0;

    private String idVerificacion;
    private IAutenticacionServicio servicioAutenticacion;
    private UsuarioDTO usuarioAutenticado;
    private boolean verificado = false;

    public void configurar(String idVerificacion, String textoBotonConfirmar,
            IAutenticacionServicio servicioAutenticacion) {
        this.idVerificacion = idVerificacion;
        this.servicioAutenticacion = servicioAutenticacion;
        this.btnConfirmar.setText(textoBotonConfirmar);
        actualizarEtiquetaPin();
    }

    public UsuarioDTO getUsuarioAutenticado() {
        return usuarioAutenticado;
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
        try {
            idVerificacion = servicioAutenticacion.reenviarCodigoMfa(idVerificacion);
            limpiarBuffer();
            actualizarEtiquetaPin();
            lblMensaje.setText("Se ha enviado un nuevo código de verificación.");
        } catch (ErrorBaseDatosException e) {
            UtilidadesFX.mostrarAlertaSimple("Error de base de datos",
                    "No se pudo completar la operación. Error al consultar la base de datos. Intente nuevamente",
                    Alert.AlertType.ERROR);
        } catch (ErrorConexionException e) {
            UtilidadesFX.mostrarAlertaSimple("Error de conexión",
                    "Error de conexión. Ocurrió un fallo de conexión al servidor. Intente nuevamente",
                    Alert.AlertType.ERROR);
        }
    }

    @FXML
    private void confirmar(ActionEvent event) {
        if (longitudActual < LONGITUD_PIN) {
            lblMensaje.setText("Ingresa los 6 dígitos del código de verificación.");
            return;
        }

        char[] codigoConsumido = null;
        try (CredencialReadOnce credencialPin = new CredencialReadOnce(bufferPin)) {
            limpiarBuffer();
            actualizarEtiquetaPin();
            codigoConsumido = credencialPin.consumirCaracteres();

            usuarioAutenticado = servicioAutenticacion.verificarCodigoMfa(idVerificacion, codigoConsumido);
            verificado = true;
            cerrarVentana();
        } catch (CredencialesInvalidasException e) {
            UtilidadesFX.mostrarAlertaSimple("Código inválido", e.getMessage(), Alert.AlertType.WARNING);
        } catch (ErrorBaseDatosException e) {
            UtilidadesFX.mostrarAlertaSimple("Error de base de datos",
                    "No se pudo completar la operación. Error al consultar la base de datos. Intente nuevamente",
                    Alert.AlertType.ERROR);
        } catch (ErrorConexionException e) {
            UtilidadesFX.mostrarAlertaSimple("Error de conexión",
                    "Error de conexión. Ocurrió un fallo de conexión al servidor. Intente nuevamente",
                    Alert.AlertType.ERROR);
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
        cerrarVentana();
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

    private void limpiarBuffer() {
        Arrays.fill(bufferPin, '\0');
        longitudActual = 0;
    }

    private void cerrarVentana() {
        Stage stage = (Stage) btnConfirmar.getScene().getWindow();
        stage.close();
    }
}
