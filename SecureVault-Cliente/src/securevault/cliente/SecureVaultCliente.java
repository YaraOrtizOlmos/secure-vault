package securevault.cliente;

import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

public class SecureVaultCliente extends Application {

    @Override
    public void start(Stage stage) throws Exception {
        Parent root = FXMLLoader.load(getClass().getResource("vistas/InicioSesion.fxml"));
        stage.setScene(new Scene(root));
        stage.setTitle("SecureVault - Inicio de sesión");
        stage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}
