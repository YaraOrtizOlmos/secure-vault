package securevault.cliente.utilidades;

import java.util.Optional;
import java.util.concurrent.Callable;
import javafx.concurrent.Task;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.layout.VBox;
import javafx.geometry.Pos;
import javafx.stage.Modality;
import javafx.stage.Stage;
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

    /**
     * Mantiene el hilo JavaFX atendiendo eventos mientras el trabajo de red o
     * criptografía se ejecuta fuera de él. El modal impide operaciones simultáneas.
     */
    public static <T> T esperar(Node origen, Callable<T> operacion) throws Exception {
        Stage espera = new Stage();
        espera.initOwner(origen.getScene().getWindow());
        espera.initModality(Modality.APPLICATION_MODAL);
        espera.setTitle("SecureVault");
        espera.setResizable(false);
        espera.setOnCloseRequest(evento -> evento.consume());
        VBox contenido = new VBox(12, new ProgressIndicator(), new Label("Procesando operación..."));
        contenido.setAlignment(Pos.CENTER);
        espera.setScene(new Scene(contenido, 260, 120));
        Task<T> tarea = new Task<T>() {
            @Override
            protected T call() throws Exception {
                return operacion.call();
            }
        };
        tarea.setOnSucceeded(evento -> espera.hide());
        tarea.setOnFailed(evento -> espera.hide());
        tarea.setOnCancelled(evento -> espera.hide());
        Thread trabajador = new Thread(tarea, "securevault-operacion");
        trabajador.setDaemon(true);
        // Arrancar al entrar en el bucle modal, incluso si la respuesta es inmediata.
        espera.setOnShown(evento -> trabajador.start());
        espera.showAndWait();
        Throwable fallo = tarea.getException();
        if (fallo instanceof Exception) {
            throw (Exception) fallo;
        }
        if (fallo instanceof Error) {
            throw (Error) fallo;
        }
        return tarea.getValue();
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
