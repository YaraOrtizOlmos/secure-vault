package securevault.cliente;

import java.io.IOException;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;
import securevault.cliente.utilidades.UtilidadesFX;

public class SecureVaultCliente extends Application {

    private static Stage primaryStage;
    private static Scene scene;

    @Override
    public void start(Stage stage) throws IOException {
        primaryStage = stage;
        primaryStage.setTitle("SecureVault - Inicio de sesión");
        primaryStage.setResizable(false);

        FXMLLoader loader = UtilidadesFX.cargarFXML("InicioSesion");
        Parent vista = loader.load();
        scene = new Scene(vista);

        primaryStage.setScene(scene);
        primaryStage.centerOnScreen();
        primaryStage.show();
    }

    public static Stage getPrimaryStage() {
        return primaryStage;
    }

    public static void setRoot(String nombreVista, String titulo) throws IOException {
        Parent vista = UtilidadesFX.cargarFXML(nombreVista).load();
        scene.setRoot(vista);
        primaryStage.setTitle(titulo);
        primaryStage.setResizable(false);
        primaryStage.sizeToScene();
        primaryStage.centerOnScreen();
    }

    public static void main(String[] args) {
        launch(args);
    }
}
