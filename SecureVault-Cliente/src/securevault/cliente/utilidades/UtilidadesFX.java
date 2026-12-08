package securevault.cliente.utilidades;

import java.util.Optional;
import javafx.fxml.FXMLLoader;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import securevault.cliente.SecureVaultCliente;

/**
 *
 * @author sebas
 */
public class UtilidadesFX {
    
    private static final String RUTA_VISTAS = "/securevault/cliente/vistas/";

    private UtilidadesFX() {}

    public static FXMLLoader cargarFXML(String nombreVista) {
        return new FXMLLoader(SecureVaultCliente.class.getResource(RUTA_VISTAS + nombreVista + ".fxml"));
    }

    public static void mostrarAlertaSimple(String titulo, String mensaje, Alert.AlertType tipo) {
        Alert alerta = new Alert(tipo);
        alerta.setTitle(titulo);
        alerta.setHeaderText(null);
        alerta.setContentText(mensaje);
        alerta.showAndWait();
    }

    public static boolean mostrarAlertaConfirmacion(String titulo, String encabezado, String mensaje) {
        Alert alerta = new Alert(Alert.AlertType.CONFIRMATION);
        alerta.setTitle(titulo);
        alerta.setHeaderText(encabezado);
        alerta.setContentText(mensaje);

        Optional<ButtonType> resultado = alerta.showAndWait();
        return resultado.isPresent() && resultado.get() == ButtonType.OK;
    }
    
}
