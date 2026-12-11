package securevault.cliente.controladores;

import java.io.IOException;
import java.util.List;
import javafx.application.Platform;
import securevault.cliente.modelos.ResultadoAuditoriaDTO;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.cell.PropertyValueFactory;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.RegistroBitacoraSeguridadDTO;
import securevault.cliente.modelos.UsuarioDTO;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.cliente.servicios.IAutenticacionServicio;
import securevault.cliente.servicios.IBitacoraServicio;
import securevault.cliente.servicios.red.AutenticacionServicioRed;
import securevault.cliente.servicios.red.BitacoraServicioRed;
import securevault.cliente.servicios.red.CodigosRespuesta;
import securevault.cliente.utilidades.NavegadorVistas;
import securevault.cliente.utilidades.UtilidadesFX;

public class AuditorController {

    private static final String ETIQUETA_SIN_EJECUTAR =
            "Auditoría sin ejecutar";
    private static final String ETIQUETA_INTEGRA =
            "Resultado: Auditoría íntegra";
    private static final String ETIQUETA_ALTERADA =
            "Resultado: Alteración detectada";

    @FXML
    private Button btnCerrarSesion;
    @FXML
    private TableView<RegistroBitacoraSeguridadDTO> tblBitacora;
    @FXML
    private TableColumn<RegistroBitacoraSeguridadDTO, Integer> colId;
    @FXML
    private TableColumn<RegistroBitacoraSeguridadDTO, String> colFecha;
    @FXML
    private TableColumn<RegistroBitacoraSeguridadDTO, String> colUsuario;
    @FXML
    private TableColumn<RegistroBitacoraSeguridadDTO, String> colEvento;
    @FXML
    private TableColumn<RegistroBitacoraSeguridadDTO, String> colDetalle;
    @FXML
    private TableColumn<RegistroBitacoraSeguridadDTO, String> colEstado;
    @FXML
    private Label lblResultado;
    @FXML
    private Button btnActualizar;
    @FXML
    private Button btnAuditar;

    private final IBitacoraServicio servicioBitacora =
            new BitacoraServicioRed();
    private final IAutenticacionServicio servicioAutenticacion =
            new AutenticacionServicioRed();

    private final ObservableList<RegistroBitacoraSeguridadDTO> registros =
            FXCollections.observableArrayList();

    @FXML
    public void initialize() {
        configurarTablaBitacora();
        Platform.runLater(this::cargarBitacora);
    }

    @FXML
    private void actualizarBitacora(ActionEvent event) {
        cargarBitacora();
    }

    @FXML
    private void ejecutarAuditoria(ActionEvent event) {
        UsuarioDTO usuario = obtenerSesionValida();
        if (usuario == null) {
            return;
        }

        lblResultado.setText(ETIQUETA_SIN_EJECUTAR);
        registros.clear();
        try {
            ResultadoAuditoriaDTO resultado =
                    servicioBitacora.ejecutarAuditoria(usuario.getTokenAcceso());
            registros.setAll(resultado.getRegistros());

            if (resultado.getResultados().isEmpty()) {
                lblResultado.setText("Auditoría completada: sin órdenes");
                return;
            }

            if (resultado.isIntegridadVerificada()) {
                lblResultado.setText(ETIQUETA_INTEGRA);
                UtilidadesFX.mostrarAlertaSimple(
                        "Auditoría completada",
                        "Auditoría ejecutada: Todos los registros de la "
                        + "bitácora son válidos.",
                        Alert.AlertType.INFORMATION);
            } else {
                lblResultado.setText(ETIQUETA_ALTERADA);
                UtilidadesFX.mostrarAlertaSimple(
                        "Alerta de integridad",
                        "Alerta de integridad. Se detectó una alteración en "
                        + "los registros de la bitácora de seguridad.",
                        Alert.AlertType.WARNING);
            }
        } catch (ErrorServicioException ex) {
            manejarErrorCodigoServicio(
                    ex,
                    "No se pudo ejecutar la auditoría de la bitácora. "
                    + "Intente nuevamente.");
        } catch (ErrorBaseDatosException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de base de datos",
                    "No se pudo ejecutar la auditoría de la bitácora. Error "
                    + "al consultar la base de datos. Intente nuevamente.",
                    Alert.AlertType.ERROR);
        } catch (ErrorConexionException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de conexión",
                    "Error de conexión. Ocurrió un fallo de conexión con el "
                    + "servidor. Intente nuevamente.",
                    Alert.AlertType.ERROR);
        }
    }

    @FXML
    private void cerrarSesion(ActionEvent event) {
        UsuarioDTO usuario = SesionUsuario.getUsuarioActual();
        if (usuario != null && usuario.getTokenAcceso() != null) {
            try {
                servicioAutenticacion.cerrarSesion(usuario.getTokenAcceso());
            } catch (ErrorConexionException | ErrorServicioException ex) {
                UtilidadesFX.mostrarAlertaSimple(
                        "Aviso al cerrar sesión",
                        "No se pudo notificar el cierre al servidor; se "
                        + "cerrará la sesión local.",
                        Alert.AlertType.WARNING);
            }
        }

        SesionUsuario.cerrarSesion();
        try {
            NavegadorVistas.irAInicioSesion();
        } catch (IOException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de interfaz",
                    "No se pudo regresar a la pantalla de inicio de sesión.",
                    Alert.AlertType.ERROR);
        }
    }

    private void configurarTablaBitacora() {
        colId.setCellValueFactory(
                new PropertyValueFactory<>("idBitacora"));
        colId.setCellFactory(columna -> new javafx.scene.control.TableCell<RegistroBitacoraSeguridadDTO, Integer>() {
            @Override
            protected void updateItem(Integer valor, boolean vacio) {
                super.updateItem(valor, vacio);
                setText(vacio || valor == null || valor == 0 ? "" : valor.toString());
            }
        });
        colFecha.setCellValueFactory(
                new PropertyValueFactory<>("fecha"));
        colUsuario.setCellValueFactory(
                new PropertyValueFactory<>("usuario"));
        colEvento.setCellValueFactory(
                new PropertyValueFactory<>("operacion"));
        colDetalle.setCellValueFactory(
                new PropertyValueFactory<>("detalle"));
        colEstado.setCellValueFactory(
                new PropertyValueFactory<>("estado"));

        tblBitacora.setItems(registros);
        tblBitacora.setPlaceholder(new Label("Tabla sin contenido"));
    }

    private void cargarBitacora() {
        UsuarioDTO usuario = obtenerSesionValida();
        if (usuario == null) {
            return;
        }

        lblResultado.setText(ETIQUETA_SIN_EJECUTAR);
        try {
            List<RegistroBitacoraSeguridadDTO> lista =
                    servicioBitacora.consultarBitacora(usuario.getTokenAcceso());
            registros.setAll(lista);
        } catch (ErrorServicioException ex) {
            manejarErrorCodigoServicio(
                    ex,
                    "No se pudo consultar la bitácora de seguridad. Intente "
                    + "nuevamente.");
        } catch (ErrorBaseDatosException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de base de datos",
                    "No se pudo consultar la bitácora de seguridad. Error al "
                    + "consultar la base de datos. Intente nuevamente.",
                    Alert.AlertType.ERROR);
        } catch (ErrorConexionException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de conexión",
                    "Error de conexión. Ocurrió un fallo de conexión con el "
                    + "servidor. Intente nuevamente.",
                    Alert.AlertType.ERROR);
        }
    }

    private UsuarioDTO obtenerSesionValida() {
        UsuarioDTO usuario = SesionUsuario.getUsuarioActual();
        if (usuario == null || usuario.getTokenAcceso() == null) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Sesión no válida",
                    "No hay una sesión activa. Inicia sesión nuevamente.",
                    Alert.AlertType.WARNING);
            return null;
        }
        return usuario;
    }

    private void manejarErrorCodigoServicio(
            ErrorServicioException ex, String mensajeGenerico) {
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

        if (CodigosRespuesta.ACCESO_DENEGADO.equals(ex.getCodigo())) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Acceso denegado",
                    ex.getMessage(),
                    Alert.AlertType.WARNING);
            return;
        }

        UtilidadesFX.mostrarAlertaSimple(
                "Error del servicio",
                ex.getMessage() != null ? ex.getMessage() : mensajeGenerico,
                Alert.AlertType.ERROR);
    }
}
