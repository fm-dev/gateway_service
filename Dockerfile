FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY src/FMDev.Gateway/FMDev.Gateway.csproj src/FMDev.Gateway/
RUN dotnet restore src/FMDev.Gateway/FMDev.Gateway.csproj
COPY src/FMDev.Gateway/ src/FMDev.Gateway/
RUN dotnet publish src/FMDev.Gateway/FMDev.Gateway.csproj -c Release --no-restore -o /out /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /out .
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
USER $APP_UID
CMD ["sh", "-c", "export ASPNETCORE_HTTP_PORTS=\"${PORT:-${ASPNETCORE_HTTP_PORTS}}\"; exec dotnet FMDev.Gateway.dll"]
