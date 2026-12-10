package securevault.serverproxy.server.servicios;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.SignatureException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.util.List;
import javax.crypto.AEADBadTagException;
import securevault.serverproxy.server.modelos.DocumentoRespaldo;
import securevault.serverproxy.server.modelos.Orden;
import securevault.serverproxy.server.modelos.OrdenDescifrada;
import securevault.serverproxy.server.seguridad.DatosCanonicosFirma;
import securevault.serverproxy.server.seguridad.FirmaDigitalUtil;
import securevault.serverproxy.server.seguridad.ValidadorOrden;

public final class ServicioIntegridadOrden {

    private final ServicioConsultaOrden servicioConsultaOrden;

    public ServicioIntegridadOrden(
            ServicioConsultaOrden servicioConsultaOrden) {
        this.servicioConsultaOrden = servicioConsultaOrden;
    }

    public byte[] verificarIntegridadOrden(
            Orden orden,
            List<DocumentoRespaldo> documentos,
            String clavePublicaSolicitante)
            throws GeneralSecurityException, IOException {

        if (orden == null || orden.getIdOrden() <= 0
                || orden.getIdSolicitante() <= 0 || orden.getFechaRegistro() == null
                || orden.getFolio() == null || !orden.getFolio().matches("[A-Z0-9]{4}")
                || !ValidadorOrden.esFirmaValida(orden.getFirmaSolicitante())) {
            return null;
        }
        try {
            OrdenDescifrada ordenDescifrada =
                    servicioConsultaOrden.descifrarOrden(orden);

            if (!ValidadorOrden.sonDatosValidos(
                    ordenDescifrada.getMonto(),
                    ordenDescifrada.getBeneficiario(),
                    ordenDescifrada.getDescripcion())) {
                return null;
            }

            if (!verificarDocumentos(orden, documentos)) {
                return null;
            }

            byte[] datosCanonicos = DatosCanonicosFirma.construirDatosOrden(
                    orden.getIdSolicitante(),
                    orden.getFolio(),
                    orden.getFechaRegistro().toEpochMilli(),
                    ordenDescifrada.getMonto(),
                    ordenDescifrada.getBeneficiario(),
                    ordenDescifrada.getDescripcion(),
                    documentos);

            boolean firmaValida = verificarFirmaRegistrada(
                    datosCanonicos,
                    orden.getFirmaSolicitante(),
                    clavePublicaSolicitante);

            if (!firmaValida) {
                return null;
            }

            return FirmaDigitalUtil.calcularSha256(datosCanonicos);

        } catch (AEADBadTagException | IllegalArgumentException ex) {
            return null;
        }
    }

    // Una clave registrada ilegible es evidencia inválida, no un error de red.
    boolean verificarFirmaRegistrada(byte[] datos, byte[] firma, String clave)
            throws GeneralSecurityException {
        try {
            return FirmaDigitalUtil.verificarFirma(datos, firma, clave);
        } catch (SignatureException | InvalidKeySpecException | InvalidKeyException ex) {
            return false;
        } catch (NoSuchAlgorithmException ex) {
            throw ex;
        } catch (GeneralSecurityException ex) {
            // FirmaDigitalUtil usa GeneralSecurityException para Base64 o tamaño RSA inválido.
            if (ex.getClass() == GeneralSecurityException.class) {
                return false;
            }
            throw ex;
        }
    }

    private boolean verificarDocumentos(
            Orden orden, List<DocumentoRespaldo> documentos)
            throws GeneralSecurityException {

        if (documentos == null
                || documentos.isEmpty()
                || documentos.size() > 5) {
            return false;
        }

        boolean[] posiciones = new boolean[documentos.size()];

        for (DocumentoRespaldo documento : documentos) {

            if (documento == null || documento.getNombreArchivo() == null
                    || documento.getHashDocumento() == null
                    || documento.getHashDocumento().length != 32) {
                return false;
            }
            int posicion = documento.getPosicion();

            if (documento.getIdOrden() != orden.getIdOrden()
                    || posicion < 1
                    || posicion > documentos.size()
                    || posiciones[posicion - 1]) {
                return false;
            }

            posiciones[posicion - 1] = true;

            DocumentoRespaldo documentoDescifrado =
                    servicioConsultaOrden.descifrarDocumento(
                            orden.getFolio(), documento);

            if (documentoDescifrado == null
                    || documentoDescifrado.getArchivo().length > 5 * 1024 * 1024) {
                return false;
            }
        }

        return true;
    }
}