package securevault.cliente.utilidades;

import java.io.IOException;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Modality;
import javafx.stage.Stage;
import securevault.cliente.SecureVaultCliente;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.cliente.servicios.red.CodigosRespuesta;

/**
 *
 * @author sebas
 */
public class NavegadorVistas {
    
    private NavegadorVistas() {}

    public static String obtenerVistaPorRol(String rol) {
        if (rol == null) {
            return null;
        }

        switch (rol.toUpperCase()) {
            case "SOLICITANTE":
                return "Operador";
            case "AUTORIZADOR":
                return "Supervisor";
            case "AUDITOR":
                return "Auditor";
            default:
                return null;
        }
    }

    public static String obtenerTituloPorRol(String rol) {
        if (rol == null) {
            return "SecureVault";
        }

        switch (rol.toUpperCase()) {
            case "SOLICITANTE":
                return "SecureVault - Operador / Solicitante";
            case "AUTORIZADOR":
                return "SecureVault - Supervisor / Autorizador";
            case "AUDITOR":
                return "SecureVault - Auditor / Oficial de Seguridad";
            default:
                return "SecureVault";
        }
    }

    public static void irAInicioSesion() throws IOException {
        SecureVaultCliente.setRoot("InicioSesion", "SecureVault - Inicio de sesión");
    }

    public static void irAPantallaPorRol(String rol) throws IOException {
        String vista = obtenerVistaPorRol(rol);
        if (vista != null) {
            SecureVaultCliente.setRoot(vista, obtenerTituloPorRol(rol));
        }
    }

    public static Stage crearVentanaModal(FXMLLoader loader, String titulo) throws IOException {
        Parent raiz = loader.load();
        Stage modal = new Stage();
        modal.setTitle(titulo);
        modal.initModality(Modality.APPLICATION_MODAL);
        modal.initOwner(SecureVaultCliente.getPrimaryStage());
        modal.setResizable(false);
        modal.setScene(new Scene(raiz));
        modal.centerOnScreen();
        return modal;
    }
    
    public static boolean esCodigoTokenInvalido(String codigo) {
        return CodigosRespuesta.TOKEN_INVALIDO.equals(codigo)
                || CodigosRespuesta.TOKEN_EXPIRADO.equals(codigo)
                || CodigosRespuesta.TOKEN_REVOCADO.equals(codigo);
    }

    public static void cerrarSesionLocalYRegresar() throws IOException {
        SesionUsuario.cerrarSesion();
        irAInicioSesion();
    }
    
}
