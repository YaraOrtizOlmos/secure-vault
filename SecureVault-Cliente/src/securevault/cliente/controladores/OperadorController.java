package securevault.cliente.controladores;

import java.io.File;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.text.NumberFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.event.ActionEvent;
import javafx.event.Event;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Label;
import javafx.scene.control.Tab;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.cell.PropertyValueFactory;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorIntegridadException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.DocumentoRespaldoDTO;
import securevault.cliente.modelos.OrdenFinancieraDTO;
import securevault.cliente.modelos.PreparacionOrdenDTO;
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

public class OperadorController {

    private static final int MINIMO_DOCUMENTOS = 1;
    private static final int MAXIMO_DOCUMENTOS = 5;
    private static final int LONGITUD_MAXIMA_NOMBRE = 255;
    private static final long TAMANO_MAXIMO_ARCHIVO_BYTES = 5L * 1024 * 1024;
    private static final long TAMANO_MAXIMO_TOTAL_BYTES = 25L * 1024 * 1024;
    private static final List<String> EXTENSIONES_PERMITIDAS =
            Arrays.asList("PDF", "JPG", "JPEG", "PNG");
    private static final String PATRON_MONTO = "^\\d{1,7}(\\.\\d{1,2})?$";

    // Cabeceras binarias para validar el formato real y evitar archivos renombrados
    private static final byte[] FIRMA_PDF = {0x25, 0x50, 0x44, 0x46, 0x2D};
    private static final byte[] FIRMA_JPEG = {
        (byte) 0xFF, (byte) 0xD8, (byte) 0xFF
    };
    private static final byte[] FIRMA_PNG = {
        (byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A
    };

    @FXML
    private TextField txtMonto;
    @FXML
    private TextField txtBeneficiario;
    @FXML
    private TextArea txtDescripcion;
    @FXML
    private Label lblContadorDocumentos;
    @FXML
    private TableView<DocumentoRespaldoDTO> tblDocumentos;
    @FXML
    private TableColumn<DocumentoRespaldoDTO, String> colNombreDocumento;
    @FXML
    private TableColumn<DocumentoRespaldoDTO, String> colFormatoDocumento;
    @FXML
    private Label lblMensaje;

    @FXML
    private Tab tabMisSolicitudes;
    @FXML
    private TableView<OrdenFinancieraDTO> tblSolicitudes;
    @FXML
    private TableColumn<OrdenFinancieraDTO, String> colFolio;
    @FXML
    private TableColumn<OrdenFinancieraDTO, String> colFecha;
    @FXML
    private TableColumn<OrdenFinancieraDTO, String> colBeneficiario;
    @FXML
    private TableColumn<OrdenFinancieraDTO, BigDecimal> colMonto;
    @FXML
    private TableColumn<OrdenFinancieraDTO, String> colDescripcion;
    @FXML
    private TableColumn<OrdenFinancieraDTO, String> colDocumentos;
    @FXML
    private TableColumn<OrdenFinancieraDTO, String> colEstado;

    private final IOrdenServicio servicioOrden = new OrdenServicioRed();
    private final IAutenticacionServicio servicioAutenticacion =
            new AutenticacionServicioRed();

    private final ObservableList<DocumentoRespaldoDTO> documentosAdjuntos =
            FXCollections.observableArrayList();
    private final ObservableList<OrdenFinancieraDTO> solicitudes =
            FXCollections.observableArrayList();

    @FXML
    public void initialize() {
        configurarTablaDocumentos();
        configurarTablaSolicitudes();
        actualizarContadorDocumentos();
        // El historial se carga cuando se selecciona su pestaña.
    }

    @FXML
    private void subirDocumento(ActionEvent event) {
        lblMensaje.setText("");

        if (documentosAdjuntos.size() >= MAXIMO_DOCUMENTOS) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Límite de documentos alcanzado",
                    "Solo es posible adjuntar un máximo de 5 documentos "
                    + "de respaldo por solicitud.",
                    Alert.AlertType.WARNING);
            return;
        }

        FileChooser selector = new FileChooser();
        selector.setTitle("Seleccionar documento de respaldo");
        selector.getExtensionFilters().addAll(
                new FileChooser.ExtensionFilter(
                        "Documentos permitidos (PDF, JPG, JPEG, PNG)",
                        "*.pdf", "*.PDF", "*.jpg", "*.JPG",
                        "*.jpeg", "*.JPEG", "*.png", "*.PNG"),
                new FileChooser.ExtensionFilter(
                        "Todos los archivos (*.*)", "*.*"));

        Window ventana = tblDocumentos.getScene().getWindow();
        File archivoSeleccionado = selector.showOpenDialog(ventana);
        if (archivoSeleccionado == null) {
            return;
        }

        String nombreArchivo = archivoSeleccionado.getName();
        if (nombreArchivo.codePointCount(0, nombreArchivo.length()) > LONGITUD_MAXIMA_NOMBRE
                || nombreArchivo.contains(":") || nombreArchivo.codePoints().anyMatch(Character::isISOControl)) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Nombre de archivo inválido",
                    "El nombre del documento no debe exceder los 255 "
                    + "caracteres.",
                    Alert.AlertType.WARNING);
            return;
        }

        String formato = extraerExtension(nombreArchivo);
        if (!EXTENSIONES_PERMITIDAS.contains(formato)) {
            mostrarAlertaFormatoNoPermitido();
            return;
        }

        long tamanoArchivo = archivoSeleccionado.length();
        if (tamanoArchivo <= 0) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Archivo vacío",
                    "El documento seleccionado no contiene datos.",
                    Alert.AlertType.WARNING);
            return;
        }

        if (tamanoArchivo > TAMANO_MAXIMO_ARCHIVO_BYTES) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Archivo demasiado grande",
                    "Cada documento de respaldo debe pesar como máximo 5 MB.",
                    Alert.AlertType.WARNING);
            return;
        }

        if (calcularTamanoTotalAdjuntos() + tamanoArchivo
                > TAMANO_MAXIMO_TOTAL_BYTES) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Límite de tamaño total excedido",
                    "El peso combinado de los documentos de respaldo no "
                    + "puede superar los 25 MB.",
                    Alert.AlertType.WARNING);
            return;
        }

        try {
            byte[] contenido = Files.readAllBytes(archivoSeleccionado.toPath());
            if (contenido.length > TAMANO_MAXIMO_ARCHIVO_BYTES
                    || calcularTamanoTotalAdjuntos() + contenido.length > TAMANO_MAXIMO_TOTAL_BYTES) {
                mostrarErrorValidacionFormulario("El archivo supera el límite permitido.");
                return;
            }
            if (!coincideFirmaMagica(contenido, formato)) {
                mostrarAlertaFormatoNoPermitido();
                return;
            }

            byte[] hashDocumento = FirmaDigitalUtil.calcularSha256(contenido);
            if (esDocumentoDuplicado(nombreArchivo, hashDocumento)) {
                UtilidadesFX.mostrarAlertaSimple(
                        "Documento duplicado",
                        "Este documento ya fue adjuntado a la solicitud.",
                        Alert.AlertType.WARNING);
                return;
            }

            // Se calcula el hash al adjuntar para evitar copiar bytes al enviar
            DocumentoRespaldoDTO documento = new DocumentoRespaldoDTO(
                    nombreArchivo,
                    formato,
                    contenido,
                    documentosAdjuntos.size() + 1);
            documento.setHashDocumento(hashDocumento);
            documentosAdjuntos.add(documento);
            actualizarContadorDocumentos();
        } catch (IOException | GeneralSecurityException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error al leer archivo",
                    "No se pudo leer o procesar el documento seleccionado.",
                    Alert.AlertType.ERROR);
        }
    }

    private boolean esDocumentoDuplicado(
            String nombreArchivo, byte[] hashNuevo) {
        for (DocumentoRespaldoDTO doc : documentosAdjuntos) {
            boolean mismoNombre = doc.getNombreArchivo() != null
                    && doc.getNombreArchivo().equalsIgnoreCase(nombreArchivo);
            boolean mismoContenido = doc.getHashDocumento() != null
                    && Arrays.equals(doc.getHashDocumento(), hashNuevo);

            if (mismoNombre || mismoContenido) {
                return true;
            }
        }
        return false;
    }

    @FXML
    private void quitarDocumento(ActionEvent event) {
        lblMensaje.setText("");
        DocumentoRespaldoDTO seleccionado =
                tblDocumentos.getSelectionModel().getSelectedItem();

        if (seleccionado == null) {
            lblMensaje.setText(
                    "Selecciona un documento de la tabla para quitarlo.");
            return;
        }

        documentosAdjuntos.remove(seleccionado);
        renumerarDocumentos();
        actualizarContadorDocumentos();
    }

    @FXML
    private void limpiarFormulario(ActionEvent event) {
        limpiarCamposFormulario();
    }

    @FXML
    private void enviar(ActionEvent event) {
        lblMensaje.setText("");

        BigDecimal monto = validarFormularioYObtenerMonto();
        if (monto == null) {
            return;
        }

        UsuarioDTO usuarioActivo = SesionUsuario.getUsuarioActual();
        if (usuarioActivo == null || usuarioActivo.getTokenAcceso() == null) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Sesión no válida",
                    "No hay una sesión activa. Inicia sesión nuevamente.",
                    Alert.AlertType.WARNING);
            return;
        }

        String tokenAcceso = usuarioActivo.getTokenAcceso();

        try {
            renumerarDocumentos();
            OrdenFinancieraDTO nuevaOrden = new OrdenFinancieraDTO();
            nuevaOrden.setMonto(monto);
            nuevaOrden.setBeneficiario(txtBeneficiario.getText().trim());
            nuevaOrden.setDescripcion(txtDescripcion.getText().trim());
            nuevaOrden.setIdSolicitante(usuarioActivo.getIdUsuario());
            nuevaOrden.setNombreSolicitante(usuarioActivo.getNombreUsuario());
            nuevaOrden.setDocumentos(new ArrayList<>(documentosAdjuntos));
            UtilidadesFX.esperar(tblDocumentos, () -> {
                PreparacionOrdenDTO preparacion = servicioOrden.prepararRegistroOrden(tokenAcceso);
                nuevaOrden.setFolio(preparacion.getFolio());
                nuevaOrden.setFechaRegistroEpochMillis(preparacion.getFechaRegistroEpochMillis());
                byte[] datosCanonicos = DatosCanonicosFirma.construirDatosOrden(nuevaOrden);
                nuevaOrden.setFirmaSolicitante(FirmaDigitalUtil.firmar(
                        datosCanonicos, usuarioActivo.getNombreUsuario()));
                servicioOrden.registrarOrden(nuevaOrden, tokenAcceso);
                return null;
            });

            UtilidadesFX.mostrarAlertaSimple(
                    "Registro exitoso",
                    "La orden financiera se registró correctamente.",
                    Alert.AlertType.INFORMATION);

            limpiarCamposFormulario();
            // El historial se actualiza al abrir su pestaña.
        } catch (ErrorServicioException ex) {
            manejarErrorCodigoServicio(
                    ex,
                    "No se pudo registrar la orden financiera. Intente "
                    + "nuevamente.");
        } catch (ErrorIntegridadException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de integridad",
                    ex.getMessage(),
                    Alert.AlertType.ERROR);
        } catch (ErrorBaseDatosException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de base de datos",
                    "No se pudo registrar la orden financiera. Error al "
                    + "guardar en la base de datos. Intente nuevamente.",
                    Alert.AlertType.ERROR);
        } catch (ErrorConexionException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de conexión",
                    "No se recibió confirmación del servidor. Consulta Mis solicitudes "
                    + "antes de volver a enviar la orden.",
                    Alert.AlertType.ERROR);
        } catch (IOException | GeneralSecurityException
                | IllegalArgumentException | ArithmeticException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error al procesar la firma",
                    "No se pudo procesar la orden financiera en este momento. "
                    + "Intente nuevamente más tarde o contacte al "
                    + "administrador.",
                    Alert.AlertType.ERROR);
        } catch (Exception ex) {
            UtilidadesFX.mostrarAlertaSimple("Error de registro",
                    "No se pudo completar la operación.", Alert.AlertType.ERROR);
        }
    }

    @FXML
    private void seleccionarMisSolicitudes(Event event) {
        if (tabMisSolicitudes != null && tabMisSolicitudes.isSelected()) {
            Platform.runLater(() -> {
                if (tabMisSolicitudes.isSelected() && tblSolicitudes.getScene() != null) {
                    cargarSolicitudes();
                }
            });
        }
    }

    @FXML
    private void actualizarSolicitudes(ActionEvent event) {
        cargarSolicitudes();
    }

    @FXML
    private void cerrarSesion(ActionEvent event) {
        UsuarioDTO usuarioActivo = SesionUsuario.getUsuarioActual();

        if (usuarioActivo != null && usuarioActivo.getTokenAcceso() != null) {
            try {
                UtilidadesFX.esperar((javafx.scene.Node) event.getSource(), () -> {
                    servicioAutenticacion.cerrarSesion(usuarioActivo.getTokenAcceso());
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

    @FXML
    private void verDetalleSolicitud(ActionEvent event) {
        OrdenFinancieraDTO seleccion = tblSolicitudes.getSelectionModel().getSelectedItem();
        UsuarioDTO usuario = SesionUsuario.getUsuarioActual();
        if (seleccion == null || usuario == null) {
            return;
        }
        try {
            OrdenFinancieraDTO detalle = UtilidadesFX.esperar(tblSolicitudes,
                    () -> servicioOrden.consultarDetalleOrden(seleccion.getIdOrden(), usuario.getTokenAcceso()));
            seleccion.setDocumentos(detalle.getDocumentos());
            tblSolicitudes.refresh();
            List<String> nombres = new ArrayList<>();
            for (DocumentoRespaldoDTO doc : detalle.getDocumentos()) {
                nombres.add(doc.getPosicion() + ". " + doc.getNombreArchivo());
            }
            if (nombres.isEmpty()) {
                UtilidadesFX.mostrarAlertaSimple("Detalle " + detalle.getFolio(),
                        "No hay documentos de respaldo.", Alert.AlertType.INFORMATION);
                return;
            }
            javafx.scene.control.ChoiceDialog<String> dialogo =
                    new javafx.scene.control.ChoiceDialog<>(nombres.get(0), nombres);
            dialogo.setTitle("Detalle " + detalle.getFolio());
            dialogo.setHeaderText("Estado: " + detalle.getEstado()
                    + "\nDocumentos: " + nombres.size());
            dialogo.setContentText("Selecciona un documento para descargar:");
            java.util.Optional<String> opcion = dialogo.showAndWait();
            if (!opcion.isPresent()) { return; }
            DocumentoRespaldoDTO doc = detalle.getDocumentos().get(nombres.indexOf(opcion.get()));
            FileChooser selector = new FileChooser();
            selector.setTitle("Guardar documento de respaldo");
            selector.setInitialFileName(doc.getNombreArchivo());
            File destino = selector.showSaveDialog(tblSolicitudes.getScene().getWindow());
            if (destino == null) { return; }
            UtilidadesFX.esperar(tblSolicitudes, () -> {
                byte[] contenido = servicioOrden.descargarDocumento(doc.getIdDocumento(), usuario.getTokenAcceso());
                if (!java.security.MessageDigest.isEqual(doc.getHashDocumento(),
                        FirmaDigitalUtil.calcularSha256(contenido))) {
                    throw new ErrorIntegridadException("El documento no coincide con su hash.");
                }
                Files.write(destino.toPath(), contenido);
                return null;
            });
        } catch (ErrorServicioException ex) {
            manejarErrorCodigoServicio(ex, "No se pudo consultar o descargar el documento.");
        } catch (ErrorIntegridadException ex) {
            UtilidadesFX.mostrarAlertaSimple("Problema de integridad", ex.getMessage(), Alert.AlertType.ERROR);
        } catch (Exception ex) {
            UtilidadesFX.mostrarAlertaSimple("Error de consulta o descarga",
                    "No se pudo completar la consulta o guardar el documento.",
                    Alert.AlertType.ERROR);
        }
    }

    private void configurarTablaDocumentos() {
        colNombreDocumento.setCellValueFactory(
                new PropertyValueFactory<>("nombreArchivo"));
        colFormatoDocumento.setCellValueFactory(
                new PropertyValueFactory<>("formato"));
        tblDocumentos.setItems(documentosAdjuntos);
        tblDocumentos.setPlaceholder(new Label("Tabla sin contenido"));
    }

    private void configurarTablaSolicitudes() {
        colFolio.setCellValueFactory(
                new PropertyValueFactory<>("folio"));
        colFecha.setCellValueFactory(
                new PropertyValueFactory<>("fechaRegistro"));
        colBeneficiario.setCellValueFactory(
                new PropertyValueFactory<>("beneficiario"));
        colMonto.setCellValueFactory(
                new PropertyValueFactory<>("monto"));
        colDescripcion.setCellValueFactory(
                new PropertyValueFactory<>("descripcion"));
        colDocumentos.setCellValueFactory(
                new PropertyValueFactory<>("resumenDocumentos"));
        colEstado.setCellValueFactory(
                new PropertyValueFactory<>("estado"));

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

        tblSolicitudes.setItems(solicitudes);
        tblSolicitudes.setOnMouseClicked(evento -> {
            if (evento.getClickCount() == 2) {
                verDetalleSolicitud(null);
            }
        });
        tblSolicitudes.setPlaceholder(new Label("Tabla sin contenido"));
    }

    private void cargarSolicitudes() {
        UsuarioDTO usuarioActivo = SesionUsuario.getUsuarioActual();
        if (usuarioActivo == null || usuarioActivo.getTokenAcceso() == null) {
            return;
        }

        try {
            List<OrdenFinancieraDTO> lista =
                    UtilidadesFX.esperar(tblSolicitudes, () -> servicioOrden.consultarMisSolicitudes(
                            usuarioActivo.getTokenAcceso()));
            solicitudes.setAll(lista);
        } catch (ErrorServicioException ex) {
            manejarErrorCodigoServicio(
                    ex,
                    "No se pudo consultar el estado de las solicitudes. "
                    + "Intente nuevamente.");
        } catch (ErrorBaseDatosException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de base de datos",
                    "No se pudo consultar el estado de las solicitudes. "
                    + "Error al consultar la base de datos. Intente "
                    + "nuevamente.",
                    Alert.AlertType.ERROR);
        } catch (ErrorConexionException ex) {
            UtilidadesFX.mostrarAlertaSimple(
                    "Error de conexión",
                    "Error de conexión. Ocurrió un fallo de conexión con el "
                    + "servidor. Intente nuevamente.",
                    Alert.AlertType.ERROR);
        } catch (Exception ex) {
            UtilidadesFX.mostrarAlertaSimple("Error de consulta",
                    "No se pudo completar la operación.", Alert.AlertType.ERROR);
        }
    }

    private BigDecimal validarFormularioYObtenerMonto() {
        String textoMonto = txtMonto.getText().trim();
        String beneficiario = txtBeneficiario.getText().trim();
        String descripcion = txtDescripcion.getText().trim();

        if (textoMonto.isEmpty()
                || beneficiario.isEmpty()
                || descripcion.isEmpty()) {
            mostrarErrorValidacionFormulario(
                    "Completa los campos monto, beneficiario y descripción.");
            return null;
        }

        if (!textoMonto.matches(PATRON_MONTO)) {
            mostrarErrorValidacionFormulario(
                    "El monto debe ser numérico positivo con hasta 2 "
                    + "decimales.");
            return null;
        }

        BigDecimal monto = new BigDecimal(textoMonto)
                .setScale(2, RoundingMode.UNNECESSARY);

        if (monto.compareTo(new BigDecimal("1.00")) < 0
                || monto.compareTo(new BigDecimal("9999999.00")) > 0) {
            mostrarErrorValidacionFormulario(
                    "El monto debe estar entre 1.00 y 9999999.00.");
            return null;
        }

        if (beneficiario.codePointCount(0, beneficiario.length()) > 150
                || descripcion.codePointCount(0, descripcion.length()) > 500) {
            mostrarErrorValidacionFormulario("Beneficiario: máximo 150 caracteres. Descripción: máximo 500.");
            return null;
        }

        if (documentosAdjuntos.size() < MINIMO_DOCUMENTOS
                || documentosAdjuntos.size() > MAXIMO_DOCUMENTOS) {
            mostrarErrorValidacionFormulario(
                    "Debes adjuntar entre 1 y 5 documentos de respaldo.");
            return null;
        }

        return monto;
    }

    private void mostrarErrorValidacionFormulario(String detalle) {
        lblMensaje.setText(detalle);
        UtilidadesFX.mostrarAlertaSimple(
                "Datos inválidos o incompletos",
                "Verifique los datos ingresados. Existen campos obligatorios "
                + "vacíos, falta adjuntar al menos un documento de respaldo "
                + "o algún dato tiene formato inválido.",
                Alert.AlertType.WARNING);
    }

    private void mostrarAlertaFormatoNoPermitido() {
        UtilidadesFX.mostrarAlertaSimple(
                "Formato no permitido",
                "Formato de archivo no permitido. Solo se aceptan archivos "
                + "PDF, JPG, JPEG o PNG.",
                Alert.AlertType.WARNING);
    }

    private boolean coincideFirmaMagica(byte[] contenido, String formato) {
        if ("PDF".equals(formato)) {
            return comienzaCon(contenido, FIRMA_PDF);
        }
        if ("JPG".equals(formato) || "JPEG".equals(formato)) {
            return comienzaCon(contenido, FIRMA_JPEG);
        }
        if ("PNG".equals(formato)) {
            return comienzaCon(contenido, FIRMA_PNG);
        }
        return false;
    }

    private boolean comienzaCon(byte[] datos, byte[] prefijo) {
        if (datos == null || datos.length < prefijo.length) {
            return false;
        }
        for (int i = 0; i < prefijo.length; i++) {
            if (datos[i] != prefijo[i]) {
                return false;
            }
        }
        return true;
    }

    private long calcularTamanoTotalAdjuntos() {
        long total = 0L;
        for (DocumentoRespaldoDTO doc : documentosAdjuntos) {
            if (doc.getArchivo() != null) {
                total += doc.getArchivo().length;
            }
        }
        return total;
    }

    private String extraerExtension(String nombreArchivo) {
        int ultimoPunto = nombreArchivo.lastIndexOf('.');
        if (ultimoPunto < 0 || ultimoPunto == nombreArchivo.length() - 1) {
            return "";
        }
        return nombreArchivo.substring(ultimoPunto + 1)
                .toUpperCase(Locale.ROOT);
    }

    private void renumerarDocumentos() {
        int posicion = 1;
        for (DocumentoRespaldoDTO doc : documentosAdjuntos) {
            doc.setPosicion(posicion++);
        }
    }

    private void actualizarContadorDocumentos() {
        lblContadorDocumentos.setText(
                documentosAdjuntos.size() + " de " + MAXIMO_DOCUMENTOS
                + " documentos");
    }

    private void limpiarCamposFormulario() {
        txtMonto.clear();
        txtBeneficiario.clear();
        txtDescripcion.clear();
        documentosAdjuntos.clear();
        lblMensaje.setText("");
        actualizarContadorDocumentos();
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