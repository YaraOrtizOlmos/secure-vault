package securevault.cliente.controladores;

import java.io.IOException;
import java.util.Arrays;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.control.Alert;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.stage.Stage;
import securevault.cliente.excepciones.CredencialesInvalidasException;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.UsuarioDTO;
import securevault.cliente.seguridad.CredencialReadOnce;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.cliente.servicios.IAutenticacionServicio;
import securevault.cliente.servicios.red.AutenticacionServicioRed;
import securevault.cliente.utilidades.NavegadorVistas;
import securevault.cliente.utilidades.UtilidadesFX;

public class InicioSesionController {

    @FXML
    private TextField txtUsuario;
    @FXML
    private PasswordField txtContrasena;
    @FXML
    private Label lblMensaje;

    private final IAutenticacionServicio servicioAutenticacion =
            new AutenticacionServicioRed();

    @FXML
    private void iniciarSesion(ActionEvent event) {
        lblMensaje.setText("");
        String usuario = txtUsuario.getText().trim();
        char[] caracteresContrasena = txtContrasena.getText().toCharArray();

        if (!validarCampos(usuario, caracteresContrasena)) {
            Arrays.fill(caracteresContrasena, '\0');
            return;
        }

        // Se limpia el PasswordField de inmediato tras extraer los caracteres
        txtContrasena.clear();

        char[] contrasenaConsumida = null;
        try (CredencialReadOnce credencial =
                new CredencialReadOnce(caracteresContrasena)) {
            Arrays.fill(caracteresContrasena, '\0');
            contrasenaConsumida = credencial.consumirCaracteres();

            final char[] credencialEnvio = contrasenaConsumida;
            String idVerificacion = UtilidadesFX.esperar(txtUsuario,
                    () -> servicioAutenticacion.validarCredenciales(usuario, credencialEnvio));
            procesarVerificacionMfa(idVerificacion);

        } catch (ErrorServicioException e) {
            manejarErrorServicioInicio(e);
        } catch (CredencialesInvalidasException e) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Credenciales incorrectas",
                    e.getMessage(),
                    Alert.AlertType.WARNING);
        } catch (ErrorBaseDatosException e) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de base de datos",
                    e.getMessage(),
                    Alert.AlertType.ERROR);
        } catch (ErrorConexionException e) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de conexión",
                    e.getMessage(),
                    Alert.AlertType.ERROR);
        } catch (IOException e) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de interfaz",
                    "No se pudo cargar la pantalla solicitada.",
                    Alert.AlertType.ERROR);
        } catch (Exception ex) {
            UtilidadesFX.mostrarAlertaSimple("Error de autenticación",
                    "No se pudo completar la operación.", Alert.AlertType.ERROR);
        } finally {
            if (contrasenaConsumida != null) {
                Arrays.fill(contrasenaConsumida, '\0');
            }
        }
    }

    private void manejarErrorServicioInicio(ErrorServicioException ex) {
        if (NavegadorVistas.esCodigoTokenInvalido(ex.getCodigo())) {
            try {
                NavegadorVistas.cerrarSesionLocalYRegresar();
            } catch (IOException ioEx) {
                UtilidadesFX.mostrarAlertaSimple(
                        "Error de interfaz",
                        "No se pudo regresar a inicio de sesión.",
                        Alert.AlertType.ERROR);
            }
            return;
        }

        UtilidadesFX.mostrarAlertaSimple(
                "Error de autenticación",
                ex.getMessage(),
                Alert.AlertType.WARNING);
    }

    private boolean validarCampos(String usuario, char[] contrasena) {
        if (usuario.isEmpty() && contrasena.length == 0) {
            lblMensaje.setText("Ingresa tu usuario y contraseña.");
            return false;
        }
        if (usuario.isEmpty()) {
            lblMensaje.setText("Ingresa tu usuario.");
            return false;
        }
        if (contrasena.length == 0) {
            lblMensaje.setText("Ingresa tu contraseña.");
            return false;
        }
        return true;
    }

    private void procesarVerificacionMfa(String idVerificacion)
            throws IOException {
        FXMLLoader loader = UtilidadesFX.cargarFXML("CodigoVerificacion");
        Stage modal = NavegadorVistas.crearVentanaModal(
                loader, "SecureVault - Verificación MFA");

        CodigoVerificacionController controladorMfa = loader.getController();
        controladorMfa.configurar(
                idVerificacion, "Verificar", servicioAutenticacion);
        modal.showAndWait();

        if (controladorMfa.isVerificado()
                && controladorMfa.getUsuarioAutenticado() != null) {
            UsuarioDTO usuario = controladorMfa.getUsuarioAutenticado();
            SesionUsuario.iniciarSesion(usuario);
            NavegadorVistas.irAPantallaPorRol(usuario.getRol());
        }
    }
}