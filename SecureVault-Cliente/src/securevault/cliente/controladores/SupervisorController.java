package securevault.cliente.controladores;

import java.io.File;
import java.io.IOException;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.text.NumberFormat;
import java.util.List;
import java.util.Locale;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.control.Alert;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.cell.PropertyValueFactory;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorIntegridadException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.DocumentoRespaldoDTO;
import securevault.cliente.modelos.OrdenFinancieraDTO;
import securevault.cliente.modelos.PreparacionEvaluacionDTO;
import securevault.cliente.modelos.UsuarioDTO;
import securevault.cliente.seguridad.DatosCanonicosFirma;
import securevault.cliente.seguridad.FirmaDigitalUtil;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.cliente.servicios.IAutenticacionServicio;
import securevault.cliente.servicios.IOrdenServicio;
import securevault.cliente.servicios.red.AutenticacionServicioRed;
import securevault.cliente.servicios.red.OrdenServicioRed;
import securevault.cliente.servicios.red.CodigosRespuesta;
import securevault.cliente.utilidades.NavegadorVistas;
import securevault.cliente.utilidades.UtilidadesFX;

public class SupervisorController {

    private static final String DECISION_APROBADA = "APROBADA";
    private static final String DECISION_RECHAZADA = "RECHAZADA";
    private static final String ESTADO_PENDIENTE = "PENDIENTE";

    @FXML
    private TableView<OrdenFinancieraDTO> tblPendientes;
    @FXML
    private TableColumn<OrdenFinancieraDTO, String> colFolio;
    @FXML
    private TableColumn<OrdenFinancieraDTO, String> colFecha;
    @FXML
    private TableColumn<OrdenFinancieraDTO, String> colSolicitante;
    @FXML
    private TableColumn<OrdenFinancieraDTO, String> colBeneficiario;
    @FXML
    private TableColumn<OrdenFinancieraDTO, BigDecimal> colMonto;

    @FXML
    private TextField txtBeneficiario;
    @FXML
    private TextField txtMonto;
    @FXML
    private TextArea txtDescripcion;
    @FXML
    private TableView<DocumentoRespaldoDTO> tblDocumentos;
    @FXML
    private TableColumn<DocumentoRespaldoDTO, String> colNombreDocumento;
    @FXML
    private TableColumn<DocumentoRespaldoDTO, String> colFormatoDocumento;
    @FXML
    private Label lblMensaje;

    private final IOrdenServicio servicioOrden = new OrdenServicioRed();
    private final IAutenticacionServicio servicioAutenticacion =
            new AutenticacionServicioRed();

    private final ObservableList<OrdenFinancieraDTO> ordenesPendientes =
            FXCollections.observableArrayList();
    private final ObservableList<DocumentoRespaldoDTO> documentosOrden =
            FXCollections.observableArrayList();

    @FXML
    public void initialize() {
        configurarTablaPendientes();
        configurarTablaDocumentos();
        limpiarDetalle();
        Platform.runLater(this::cargarOrdenesPendientes);
    }

    @FXML
    private void actualizarPendientes(ActionEvent event) {
        lblMensaje.setText("");
        limpiarDetalle();
        cargarOrdenesPendientes();
    }

    @FXML
    private void descargarDocumento(ActionEvent event) {
        lblMensaje.setText("");
        DocumentoRespaldoDTO doc =
                tblDocumentos.getSelectionModel().getSelectedItem();
        if (doc == null) {
            lblMensaje.setText("Selecciona un documento para descargarlo.");
            return;
        }

        UsuarioDTO usuario = obtenerSesionValida();
        if (usuario == null) {
            return;
        }

        try {
            FileChooser selector = new FileChooser();
            selector.setTitle("Guardar documento de respaldo");
            selector.setInitialFileName(doc.getNombreArchivo());
            File destino = selector.showSaveDialog(
                    tblDocumentos.getScene().getWindow());
            if (destino == null) {
                return;
            }

            UtilidadesFX.esperar(tblDocumentos, () -> {
                byte[] contenido = servicioOrden.descargarDocumento(
                        doc.getIdDocumento(), usuario.getTokenAcceso());
                if (!java.security.MessageDigest.isEqual(doc.getHashDocumento(),
                        FirmaDigitalUtil.calcularSha256(contenido))) {
                    throw new ErrorIntegridadException("El documento no coincide con su hash.");
                }
                Files.write(destino.toPath(), contenido);
                return null;
            });
            lblMensaje.setText("Documento guardado en: " + destino.getName());
        } catch (ErrorServicioException ex) {
            manejarErrorCodigoServicio(
                    ex,
                    "No se pudo descargar el documento. Intente nuevamente.");
        } catch (ErrorBaseDatosException | ErrorConexionException ex) {
            manejarErrorServicio(
                    ex,
                    "No se pudo completar la evaluación de la orden "
                    + "financiera. Error en la base de datos. Intente "
                    + "nuevamente.");
        } catch (ErrorIntegridadException ex) {
            UtilidadesFX.mostrarAlertaSimple("Problema de integridad", ex.getMessage(), Alert.AlertType.ERROR);
        } catch (IOException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error al guardar archivo",
                    "No se pudo guardar el documento en la ubicación "
                    + "seleccionada.",
                    Alert.AlertType.ERROR);
        } catch (Exception ex) {
            UtilidadesFX.mostrarAlertaSimple("Error de operación",
                    "No se pudo completar la operación.", Alert.AlertType.ERROR);
        }
    }

    @FXML
    private void aprobar(ActionEvent event) {
        procesarEvaluacion(DECISION_APROBADA);
    }

    @FXML
    private void rechazar(ActionEvent event) {
        procesarEvaluacion(DECISION_RECHAZADA);
    }

    @FXML
    private void cerrarSesion(ActionEvent event) {
        UsuarioDTO usuario = SesionUsuario.getUsuarioActual();
        if (usuario != null && usuario.getTokenAcceso() != null) {
            try {
                UtilidadesFX.esperar(tblPendientes, () -> {
                    servicioAutenticacion.cerrarSesion(usuario.getTokenAcceso());
                    return null;
                });
            } catch (Exception ex) {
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

    private void procesarEvaluacion(String decision) {
        lblMensaje.setText("");
        OrdenFinancieraDTO seleccionada =
                tblPendientes.getSelectionModel().getSelectedItem();
        if (seleccionada == null) {
            lblMensaje.setText(
                    "Selecciona una orden pendiente para evaluarla.");
            return;
        }

        UsuarioDTO usuario = obtenerSesionValida();
        if (usuario == null) {
            return;
        }

        // RV-02: Impide que el mismo usuario apruebe o rechace su propia orden
        if (seleccionada.getIdSolicitante() > 0
                && seleccionada.getIdSolicitante() == usuario.getIdUsuario()) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Operación no permitida",
                    "No puedes evaluar una orden financiera registrada por tu "
                    + "propio usuario.",
                    Alert.AlertType.WARNING);
            return;
        }

        String token = usuario.getTokenAcceso();
        try {
            OrdenFinancieraDTO orden = UtilidadesFX.esperar(tblPendientes,
                    () -> servicioOrden.consultarDetalleOrden(seleccionada.getIdOrden(), token));

            // RV-01: Solo se evaluan ordenes en estado PENDIENTE
            if (!ESTADO_PENDIENTE.equalsIgnoreCase(orden.getEstado())) {
                UtilidadesFX.mostrarAlertaSimple(
                        "Orden no pendiente",
                        "Únicamente se pueden evaluar órdenes en estado "
                        + "Pendiente.",
                        Alert.AlertType.WARNING);
                return;
            }

            String idVerificacion = UtilidadesFX.esperar(tblPendientes,
                    () -> servicioOrden.iniciarEvaluacionOrden(orden.getIdOrden(), decision, token));
            PreparacionEvaluacionDTO preparacion =
                    solicitarConfirmacionMfa(idVerificacion, token);
            if (preparacion == null) {
                lblMensaje.setText(
                        "La evaluación fue cancelada; la orden permanece "
                        + "en estado Pendiente.");
                return;
            }

            if (!decision.equals(preparacion.getDecision())
                    || preparacion.getIdOrden() != orden.getIdOrden()
                    || SesionUsuario.getUsuarioActual() != usuario) {
                throw new ErrorIntegridadException("La preparación no corresponde a la evaluación solicitada.");
            }

            UtilidadesFX.esperar(tblPendientes, () -> {
                // Encadena la firma del autorizador con la orden original y su firma
                byte[] bytesOrden = DatosCanonicosFirma.construirDatosOrden(orden);
                byte[] hashOrden = FirmaDigitalUtil.calcularSha256(bytesOrden);
                byte[] bytesEval = DatosCanonicosFirma.construirDatosEvaluacion(
                    usuario, orden, preparacion, hashOrden);
                byte[] firmaAutorizador = FirmaDigitalUtil.firmar(
                    bytesEval, usuario.getNombreUsuario());

                servicioOrden.registrarEvaluacionOrden(
                    orden.getIdOrden(),
                    preparacion.getDecision(),
                    preparacion.getFechaEvaluacionEpochMillis(),
                    firmaAutorizador,
                    token);
                return null;
            });

            String mensajeExito = DECISION_APROBADA.equals(decision)
                    ? "La orden financiera fue aprobada correctamente."
                    : "La orden financiera fue rechazada correctamente.";
            UtilidadesFX.mostrarAlertaSimple(
                    "Evaluación registrada",
                    mensajeExito,
                    Alert.AlertType.INFORMATION);

            limpiarDetalle();
            cargarOrdenesPendientes();
        } catch (ErrorServicioException ex) {
            manejarErrorCodigoServicio(
                    ex,
                    "No se pudo completar la evaluación de la orden "
                    + "financiera. Intente nuevamente.");
        } catch (ErrorIntegridadException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Problema de integridad",
                    "No es posible evaluar la orden financiera. Se detectó "
                    + "un problema de integridad en la solicitud.",
                    Alert.AlertType.ERROR);
        } catch (ErrorBaseDatosException | ErrorConexionException ex) {
            manejarErrorServicio(
                    ex,
                    "No se pudo completar la evaluación de la orden "
                    + "financiera. Error en la base de datos. Intente "
                    + "nuevamente.");
        } catch (IOException | GeneralSecurityException
                | IllegalArgumentException | ArithmeticException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error al procesar la resolución",
                    "No se pudo procesar la evaluación de la orden "
                    + "financiera en este momento. Intente nuevamente más "
                    + "tarde o contacte al administrador.",
                    Alert.AlertType.ERROR);
        } catch (Exception ex) {
            UtilidadesFX.mostrarAlertaSimple("Error de operación",
                    "No se pudo completar la operación.", Alert.AlertType.ERROR);
        }
    }

    private PreparacionEvaluacionDTO solicitarConfirmacionMfa(
            String idVerificacion, String token) throws IOException {
        FXMLLoader loader = UtilidadesFX.cargarFXML("CodigoVerificacion");
        Stage modal = NavegadorVistas.crearVentanaModal(
                loader, "SecureVault - Confirmación MFA");

        CodigoVerificacionController controladorMfa = loader.getController();
        controladorMfa.configurarEvaluacion(
                idVerificacion, "Confirmar", token, servicioOrden);
        modal.showAndWait();

        if (!controladorMfa.isVerificado()) {
            return null;
        }

        return controladorMfa.getPreparacionEvaluacion();
    }

    private void configurarTablaPendientes() {
        colFolio.setCellValueFactory(new PropertyValueFactory<>("folio"));
        colFecha.setCellValueFactory(
                new PropertyValueFactory<>("fechaRegistro"));
        colSolicitante.setCellValueFactory(
                new PropertyValueFactory<>("nombreSolicitante"));
        colBeneficiario.setCellValueFactory(
                new PropertyValueFactory<>("beneficiario"));
        colMonto.setCellValueFactory(new PropertyValueFactory<>("monto"));

        NumberFormat formatoMoneda = NumberFormat.getCurrencyInstance(
                new Locale("es", "MX"));
        colMonto.setCellFactory(columna ->
                new TableCell<OrdenFinancieraDTO, BigDecimal>() {
                    @Override
                    protected void updateItem(BigDecimal valor, boolean vacio) {
                        super.updateItem(valor, vacio);
                        if (vacio || valor == null) {
                            setText(null);
                        } else {
                            setText(formatoMoneda.format(valor));
                        }
                    }
                });

        tblPendientes.setItems(ordenesPendientes);
        tblPendientes.setPlaceholder(new Label("Tabla sin contenido"));
        tblPendientes.getSelectionModel().selectedItemProperty()
                .addListener((obs, anterior, seleccion) -> {
                    limpiarDetalle();
                    if (seleccion != null) {
                        Platform.runLater(() -> {
                            if (tblPendientes.getScene() != null
                                    && tblPendientes.getSelectionModel().getSelectedItem() == seleccion) {
                                cargarDetalleOrden(seleccion.getIdOrden());
                            }
                        });
                    }
                });
    }

    private void configurarTablaDocumentos() {
        colNombreDocumento.setCellValueFactory(
                new PropertyValueFactory<>("nombreArchivo"));
        colFormatoDocumento.setCellValueFactory(
                new PropertyValueFactory<>("formato"));
        tblDocumentos.setItems(documentosOrden);
        tblDocumentos.setPlaceholder(new Label("Tabla sin contenido"));
    }

    private void cargarOrdenesPendientes() {
        UsuarioDTO usuario = obtenerSesionValida();
        if (usuario == null) {
            return;
        }

        try {
            List<OrdenFinancieraDTO> lista =
                    UtilidadesFX.esperar(tblPendientes, () -> servicioOrden.consultarOrdenesPendientes(
                            usuario.getTokenAcceso()));
            ordenesPendientes.setAll(lista);
        } catch (ErrorServicioException ex) {
            manejarErrorCodigoServicio(
                    ex,
                    "No se pudieron consultar las solicitudes pendientes. "
                    + "Intente nuevamente.");
        } catch (ErrorBaseDatosException | ErrorConexionException ex) {
            manejarErrorServicio(
                    ex,
                    "No se pudieron consultar las solicitudes pendientes. "
                    + "Error al consultar la base de datos. Intente "
                    + "nuevamente.");
        } catch (Exception ex) {
            UtilidadesFX.mostrarAlertaSimple("Error de operación",
                    "No se pudo completar la operación.", Alert.AlertType.ERROR);
        }
    }

    private void cargarDetalleOrden(int idOrden) {
        UsuarioDTO usuario = obtenerSesionValida();
        if (usuario == null) {
            return;
        }

        try {
            OrdenFinancieraDTO detalle = UtilidadesFX.esperar(tblPendientes,
                    () -> servicioOrden.consultarDetalleOrden(idOrden, usuario.getTokenAcceso()));
            OrdenFinancieraDTO actual = tblPendientes.getSelectionModel().getSelectedItem();
            if (actual == null || actual.getIdOrden() != idOrden) {
                return;
            }
            txtBeneficiario.setText(textoSeguro(detalle.getBeneficiario()));
            txtMonto.setText(detalle.getMonto() != null
                    ? detalle.getMonto().toPlainString() : "");
            txtDescripcion.setText(textoSeguro(detalle.getDescripcion()));
            if (detalle.getDocumentos() != null) {
                documentosOrden.setAll(detalle.getDocumentos());
            } else {
                documentosOrden.clear();
            }
        } catch (ErrorServicioException ex) {
            manejarErrorCodigoServicio(
                    ex,
                    "No se pudo consultar el detalle de la orden. Intente "
                    + "nuevamente.");
        } catch (ErrorBaseDatosException | ErrorConexionException ex) {
            manejarErrorServicio(
                    ex,
                    "No se pudo completar la evaluación de la orden "
                    + "financiera. Error en la base de datos. Intente "
                    + "nuevamente.");
        } catch (Exception ex) {
            UtilidadesFX.mostrarAlertaSimple("Error de operación",
                    "No se pudo completar la operación.", Alert.AlertType.ERROR);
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

    private void manejarErrorServicio(Exception ex, String mensajeBd) {
        if (ex instanceof ErrorConexionException) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de conexión",
                    "Error de conexión. Ocurrió un fallo de conexión con el "
                    + "servidor. Intente nuevamente.",
                    Alert.AlertType.ERROR);
        } else {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de base de datos",
                    mensajeBd,
                    Alert.AlertType.ERROR);
        }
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

    private String textoSeguro(String valor) {
        return valor != null ? valor : "";
    }

    private void limpiarDetalle() {
        txtBeneficiario.clear();
        txtMonto.clear();
        txtDescripcion.clear();
        documentosOrden.clear();
    }
}