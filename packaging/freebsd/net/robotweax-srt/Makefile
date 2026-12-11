PORTNAME=	robotweax-srt
DISTVERSION=	0.4.0
CATEGORIES=	net

MAINTAINER=	ports@FreeBSD.org
COMMENT=	Robotweax Transport, an independent SRT implementation
WWW=		https://github.com/Robotweax/transport

LICENSE=	MIT
LICENSE_FILE=	${WRKSRC}/LICENSE

USES=		cmake compiler:c++20-lang ssl
USE_GITHUB=	yes
GH_ACCOUNT=	Robotweax
GH_PROJECT=	transport
GH_TAGNAME=	31c0293bb99a0a25e6ff5ee3a71ed259913b56ab
USE_LDCONFIG=	yes

CMAKE_ARGS=	-DROBOTWEAX_SRT_INSTALL_LAYOUT=namespaced \
		-DROBOTWEAX_SRT_CRYPTO_BACKEND=openssl
CMAKE_ON=	BUILD_SHARED_LIBS
CMAKE_OFF=	ENABLE_AEAD_API_PREVIEW \
		ROBOTWEAX_SRT_BUILD_BENCHMARKS \
		ROBOTWEAX_SRT_BUILD_EXAMPLES \
		ROBOTWEAX_SRT_BUILD_TESTS \
		ROBOTWEAX_SRT_BUILD_TOOLS \
		ROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT \
		ROBOTWEAX_SRT_WARNINGS_AS_ERRORS

DATADIR=	${PREFIX}/share/robotweax_srt
DOCSDIR=	${PREFIX}/share/doc/robotweax_srt
PORTDOCS=	*

OPTIONS_DEFINE=	DOCS

# Install pkg-config metadata in libdata/pkgconfig per hier(7). Keeping the
# path relative keeps the generated ${pcfiledir}-based prefix correct.
post-patch:
	@${REINPLACE_CMD} -e 's|$${CMAKE_INSTALL_LIBDIR}/pkgconfig|libdata/pkgconfig|g' \
		${WRKSRC}/CMakeLists.txt

post-install-DOCS-off:
	@${RM} -r ${STAGEDIR}${DOCSDIR}

.include <bsd.port.mk>
